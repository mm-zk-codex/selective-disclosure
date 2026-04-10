#![no_std]
#![no_main]

extern crate alloc;

use airbender::crypto::blake2s::Blake2s256;
use airbender::crypto::sha3::Keccak256;
use airbender::crypto::MiniDigest;
use airbender::guest::read;

// ============================================================================
// Selective Disclosure ZK Circuit
//
// Proves that a given tx_hash was included in a zkSync OS batch that is
// committed on L1, by verifying the hash chain:
//
//   storedBatchHash (L1)
//     -> keccak256(abi_encode(StoredBatchInfo))
//       -> state_commitment = Blake2s(merkle_root || leaf_count || block_num || block_hashes_blake || timestamp)
//         -> block_hashes_blake = Blake2s(prev_hashes[1..255] || current_block_hash)
//           -> block_hash = keccak256(RLP(header))
//             -> header.transactions_root = rolling_keccak(0x00..00 || tx1 || tx2 || ...)
//               -> tx_hash ∈ block
//
// Public outputs (committed as [u32; 8]):
//   keccak256(stored_batch_hash || tx_hash)
//   The verifier checks stored_batch_hash against L1.
// ============================================================================

#[airbender::main]
fn main() -> [u32; 8] {
    // ========================================================================
    // 1. Read public inputs
    // ========================================================================
    let stored_batch_hash: [u8; 32] = read().unwrap();
    let tx_hash: [u8; 32] = read().unwrap();

    // ========================================================================
    // 2. Read StoredBatchInfo fields (private witness)
    // ========================================================================
    let batch_number: u64 = read().unwrap();
    let state_commitment: [u8; 32] = read().unwrap();
    let number_of_layer1_txs: u64 = read().unwrap();
    let priority_operations_hash: [u8; 32] = read().unwrap();
    let dependency_roots_rolling_hash: [u8; 32] = read().unwrap();
    let l2_to_l1_logs_root_hash: [u8; 32] = read().unwrap();
    let commitment: [u8; 32] = read().unwrap(); // public_input_hash

    // ========================================================================
    // 3. Verify: keccak256(abi.encode(StoredBatchInfo)) == stored_batch_hash
    // ========================================================================
    let abi_encoded = abi_encode_stored_batch_info(
        batch_number,
        &state_commitment,
        number_of_layer1_txs,
        &priority_operations_hash,
        &dependency_roots_rolling_hash,
        &l2_to_l1_logs_root_hash,
        &commitment,
    );
    let computed_hash = Keccak256::digest(&abi_encoded);
    assert_eq!(computed_hash, stored_batch_hash, "StoredBatchInfo hash mismatch");

    // ========================================================================
    // 4. Read state commitment preimage (private witness)
    // ========================================================================
    let merkle_root: [u8; 32] = read().unwrap();
    let leaf_count: u64 = read().unwrap();
    let last_block_number: u64 = read().unwrap();
    let block_hashes_blake: [u8; 32] = read().unwrap();
    let last_block_timestamp: u64 = read().unwrap();

    // ========================================================================
    // 5. Verify state_commitment = Blake2s(preimage)
    // ========================================================================
    let mut hasher = Blake2s256::new();
    hasher.update(&merkle_root);
    hasher.update(&leaf_count.to_be_bytes());
    hasher.update(&last_block_number.to_be_bytes());
    hasher.update(&block_hashes_blake);
    hasher.update(&last_block_timestamp.to_be_bytes());
    let computed_state_commitment = hasher.finalize();
    assert_eq!(
        computed_state_commitment, state_commitment,
        "state commitment mismatch"
    );

    // ========================================================================
    // 6. Read block hashes for the 256-entry window (private witness)
    //    Layout: prev_hashes[1..255] then current_block_hash
    //    Total: 256 hashes of 32 bytes each
    // ========================================================================
    let num_block_hashes: u32 = read().unwrap();
    assert!(num_block_hashes == 256, "expected 256 block hashes");

    let mut blake_hasher = Blake2s256::new();
    let mut target_block_hash = [0u8; 32];
    let target_block_index: u32 = read().unwrap(); // which of the 256 hashes is the target block

    for i in 0..256u32 {
        let bh: [u8; 32] = read().unwrap();
        blake_hasher.update(&bh);
        if i == target_block_index {
            target_block_hash = bh;
        }
    }
    let computed_block_hashes_blake = blake_hasher.finalize();
    assert_eq!(
        computed_block_hashes_blake, block_hashes_blake,
        "block_hashes_blake mismatch"
    );

    // ========================================================================
    // 7. Read block header fields and verify block hash (private witness)
    //    block_hash = keccak256(RLP(header))
    // ========================================================================
    let parent_hash: [u8; 32] = read().unwrap();
    let beneficiary: [u8; 20] = read().unwrap();
    let transactions_root: [u8; 32] = read().unwrap();
    let header_number: u64 = read().unwrap();
    let gas_limit: u64 = read().unwrap();
    let gas_used: u64 = read().unwrap();
    let timestamp: u64 = read().unwrap();
    let mix_hash: [u8; 32] = read().unwrap();
    let base_fee_per_gas: u64 = read().unwrap();

    let computed_block_hash = compute_block_hash(
        &parent_hash,
        &beneficiary,
        &transactions_root,
        header_number,
        gas_limit,
        gas_used,
        timestamp,
        &mix_hash,
        base_fee_per_gas,
    );
    assert_eq!(
        computed_block_hash, target_block_hash,
        "block hash mismatch"
    );

    // ========================================================================
    // 8. Verify transactions_root = rolling keccak of all tx hashes
    //    and that our target tx_hash is among them
    // ========================================================================
    let num_txs: u32 = read().unwrap();
    let mut rolling = [0u8; 32]; // starts as 0x00...00
    let mut found = false;

    for _ in 0..num_txs {
        let th: [u8; 32] = read().unwrap();
        if th == tx_hash {
            found = true;
        }
        // rolling = keccak256(rolling || th)
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&rolling);
        buf[32..].copy_from_slice(&th);
        rolling = Keccak256::digest(&buf);
    }

    assert_eq!(
        rolling, transactions_root,
        "transactions_root mismatch"
    );
    assert!(found, "tx_hash not found in block");

    // ========================================================================
    // 9. Commit public output: keccak256(stored_batch_hash || tx_hash)
    //    The verifier uses this to confirm the proof is for the right pair.
    // ========================================================================
    let mut output_buf = [0u8; 64];
    output_buf[..32].copy_from_slice(&stored_batch_hash);
    output_buf[32..].copy_from_slice(&tx_hash);
    let output_hash = Keccak256::digest(&output_buf);

    // Convert [u8; 32] -> [u32; 8] (little-endian words)
    let mut result = [0u32; 8];
    for i in 0..8 {
        result[i] = u32::from_le_bytes([
            output_hash[i * 4],
            output_hash[i * 4 + 1],
            output_hash[i * 4 + 2],
            output_hash[i * 4 + 3],
        ]);
    }
    result
}

// ============================================================================
// ABI encode StoredBatchInfo as Solidity would (packed tuple encoding)
// ============================================================================
fn abi_encode_stored_batch_info(
    batch_number: u64,
    state_commitment: &[u8; 32],
    number_of_layer1_txs: u64,
    priority_operations_hash: &[u8; 32],
    dependency_roots_rolling_hash: &[u8; 32],
    l2_to_l1_logs_root_hash: &[u8; 32],
    commitment: &[u8; 32],
) -> alloc::vec::Vec<u8> {
    // StoredBatchInfo is a struct with 9 fields, each padded to 32 bytes:
    // uint64 batchNumber          -> 32 bytes (right-padded u64)
    // bytes32 batchHash           -> 32 bytes
    // uint64 indexRepeatedStorage  -> 32 bytes (always 0)
    // uint256 numberOfLayer1Txs   -> 32 bytes
    // bytes32 priorityOpsHash     -> 32 bytes
    // bytes32 depRootsRollingHash -> 32 bytes
    // bytes32 l2LogsTreeRoot      -> 32 bytes
    // uint256 timestamp           -> 32 bytes (always 0)
    // bytes32 commitment          -> 32 bytes
    //
    // Total: 9 * 32 = 288 bytes
    let mut buf = alloc::vec![0u8; 288];

    // batchNumber (uint64, stored as right-aligned in 32 bytes)
    buf[24..32].copy_from_slice(&batch_number.to_be_bytes());

    // batchHash (bytes32)
    buf[32..64].copy_from_slice(state_commitment);

    // indexRepeatedStorageChanges = 0 (already zero)
    // offset 64..96

    // numberOfLayer1Txs (uint256 from u64)
    buf[120..128].copy_from_slice(&number_of_layer1_txs.to_be_bytes());

    // priorityOperationsHash (bytes32)
    buf[128..160].copy_from_slice(priority_operations_hash);

    // dependencyRootsRollingHash (bytes32)
    buf[160..192].copy_from_slice(dependency_roots_rolling_hash);

    // l2LogsTreeRoot (bytes32)
    buf[192..224].copy_from_slice(l2_to_l1_logs_root_hash);

    // timestamp = 0 (already zero)
    // offset 224..256

    // commitment (bytes32)
    buf[256..288].copy_from_slice(commitment);

    buf
}

// ============================================================================
// Compute block hash = keccak256(RLP(header))
// Follows the same encoding as the zkSync OS bootloader block_header.rs
// ============================================================================
fn compute_block_hash(
    parent_hash: &[u8; 32],
    beneficiary: &[u8; 20],
    transactions_root: &[u8; 32],
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    mix_hash: &[u8; 32],
    base_fee_per_gas: u64,
) -> [u8; 32] {
    // Pre-defined constants
    let empty_ommer_root_hash: [u8; 32] = [
        0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc,
        0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd,
        0x40, 0xd4, 0x93, 0x47,
    ];
    let zero32: [u8; 32] = [0u8; 32]; // state_root, receipts_root
    let zero256: [u8; 256] = [0u8; 256]; // logs_bloom
    let zero_difficulty: [u8; 32] = [0u8; 32];
    let zero_nonce: [u8; 8] = [0u8; 8];
    let empty_extra_data: [u8; 0] = [];

    // Compute RLP list content length
    let mut list_len: usize = 0;
    list_len += rlp_bytes_len(parent_hash);
    list_len += rlp_bytes_len(&empty_ommer_root_hash);
    list_len += rlp_bytes_len(beneficiary);
    list_len += rlp_bytes_len(&zero32); // state_root
    list_len += rlp_bytes_len(transactions_root);
    list_len += rlp_bytes_len(&zero32); // receipts_root
    list_len += rlp_bytes_len(&zero256); // logs_bloom
    list_len += rlp_number_len(&zero_difficulty); // difficulty
    list_len += rlp_number_len(&number.to_be_bytes()); // number
    list_len += rlp_number_len(&gas_limit.to_be_bytes());
    list_len += rlp_number_len(&gas_used.to_be_bytes());
    list_len += rlp_number_len(&timestamp.to_be_bytes());
    list_len += rlp_bytes_len(&empty_extra_data); // extra_data
    list_len += rlp_bytes_len(mix_hash);
    list_len += rlp_bytes_len(&zero_nonce); // nonce
    list_len += rlp_number_len(&base_fee_per_gas.to_be_bytes());

    // Encode into keccak hasher
    let mut hasher = Keccak256::new();

    // List prefix
    rlp_encode_list_header(list_len, &mut hasher);

    // Fields
    rlp_encode_bytes(parent_hash, &mut hasher);
    rlp_encode_bytes(&empty_ommer_root_hash, &mut hasher);
    rlp_encode_bytes(beneficiary, &mut hasher);
    rlp_encode_bytes(&zero32, &mut hasher); // state_root
    rlp_encode_bytes(transactions_root, &mut hasher);
    rlp_encode_bytes(&zero32, &mut hasher); // receipts_root
    rlp_encode_bytes(&zero256, &mut hasher); // logs_bloom
    rlp_encode_number(&zero_difficulty, &mut hasher); // difficulty
    rlp_encode_number(&number.to_be_bytes(), &mut hasher);
    rlp_encode_number(&gas_limit.to_be_bytes(), &mut hasher);
    rlp_encode_number(&gas_used.to_be_bytes(), &mut hasher);
    rlp_encode_number(&timestamp.to_be_bytes(), &mut hasher);
    rlp_encode_bytes(&empty_extra_data, &mut hasher); // extra_data
    rlp_encode_bytes(mix_hash, &mut hasher);
    rlp_encode_bytes(&zero_nonce, &mut hasher);
    rlp_encode_number(&base_fee_per_gas.to_be_bytes(), &mut hasher);

    hasher.finalize()
}

// ============================================================================
// Minimal RLP encoding helpers (streaming into Keccak256)
// ============================================================================

fn rlp_bytes_len(data: &[u8]) -> usize {
    if data.len() == 1 && data[0] < 0x80 {
        1
    } else if data.len() < 56 {
        1 + data.len()
    } else {
        1 + len_of_len(data.len()) + data.len()
    }
}

fn rlp_number_len(be_bytes: &[u8]) -> usize {
    let stripped = strip_leading_zeros(be_bytes);
    rlp_bytes_len(stripped)
}

fn rlp_encode_list_header(content_len: usize, hasher: &mut Keccak256) {
    if content_len < 56 {
        hasher.update(&[0xc0 + content_len as u8]);
    } else {
        let len_bytes = to_minimal_be(content_len);
        hasher.update(&[0xf7 + len_bytes.len() as u8]);
        hasher.update(&len_bytes);
    }
}

fn rlp_encode_bytes(data: &[u8], hasher: &mut Keccak256) {
    if data.len() == 1 && data[0] < 0x80 {
        hasher.update(data);
    } else if data.len() < 56 {
        hasher.update(&[0x80 + data.len() as u8]);
        hasher.update(data);
    } else {
        let len_bytes = to_minimal_be(data.len());
        hasher.update(&[0xb7 + len_bytes.len() as u8]);
        hasher.update(&len_bytes);
        hasher.update(data);
    }
}

fn rlp_encode_number(be_bytes: &[u8], hasher: &mut Keccak256) {
    let stripped = strip_leading_zeros(be_bytes);
    rlp_encode_bytes(stripped, hasher);
}

fn strip_leading_zeros(data: &[u8]) -> &[u8] {
    let first_nonzero = data.iter().position(|&b| b != 0);
    match first_nonzero {
        Some(pos) => &data[pos..],
        None => &[],
    }
}

fn len_of_len(len: usize) -> usize {
    if len < 0x100 {
        1
    } else if len < 0x10000 {
        2
    } else if len < 0x1000000 {
        3
    } else {
        4
    }
}

fn to_minimal_be(val: usize) -> alloc::vec::Vec<u8> {
    if val == 0 {
        return alloc::vec![0];
    }
    let bytes = val.to_be_bytes();
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
    bytes[first_nonzero..].to_vec()
}
