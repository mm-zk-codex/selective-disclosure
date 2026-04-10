use alloy_primitives::keccak256;
use anyhow::{Context, Result, bail};

/// All witness data needed by the ZK circuit.
pub struct Witness {
    pub stored_batch_hash: [u8; 32],
    pub batch_number: u64,
    pub state_commitment: [u8; 32],
    pub number_of_layer1_txs: u64,
    pub priority_operations_hash: [u8; 32],
    pub dependency_roots_rolling_hash: [u8; 32],
    pub l2_to_l1_logs_root_hash: [u8; 32],
    pub commitment: [u8; 32],
    pub merkle_root: [u8; 32],
    pub leaf_count: u64,
    pub last_block_number: u64,
    pub block_hashes_blake: [u8; 32],
    pub last_block_timestamp: u64,
    pub block_hashes_256: Vec<[u8; 32]>,
    pub target_block_index: u32,
    pub block_number: u64,
    pub header_parent_hash: [u8; 32],
    pub header_beneficiary: [u8; 20],
    pub header_transactions_root: [u8; 32],
    pub header_number: u64,
    pub header_gas_limit: u64,
    pub header_gas_used: u64,
    pub header_timestamp: u64,
    pub header_mix_hash: [u8; 32],
    pub header_base_fee: u64,
    pub tx_hashes: Vec<[u8; 32]>,
}

/// Quick lookup: find the batch number for a given tx_hash.
pub async fn find_batch_number(
    client: &reqwest::Client,
    l1_rpc: &str,
    l2_rpc: &str,
    diamond_proxy: &str,
    tx_hash: &[u8; 32],
) -> Result<u64> {
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));
    let receipt: serde_json::Value = rpc(client, l2_rpc, "eth_getTransactionReceipt", &serde_json::json!([tx_hash_hex])).await?;
    let block_number = parse_u64(receipt["blockNumber"].as_str().context("no blockNumber")?)?;
    println!("  Transaction in L2 block {}", block_number);

    let commit_info = find_batch_for_block(client, l1_rpc, diamond_proxy, block_number).await?;
    println!("  Block {} is in batch {} (blocks {}-{})", block_number, commit_info.batch_number, commit_info.first_block_number, commit_info.last_block_number);
    Ok(commit_info.batch_number)
}

pub async fn fetch_witness(
    l1_rpc: &str,
    l2_rpc: &str,
    diamond_proxy: &str,
    tx_hash: &[u8; 32],
    merkle_root: [u8; 32],
    leaf_count: u64,
) -> Result<Witness> {
    let client = reqwest::Client::new();
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));

    // 1. Get tx receipt to find its block
    let receipt: serde_json::Value = rpc(&client, l2_rpc, "eth_getTransactionReceipt", &serde_json::json!([tx_hash_hex])).await?;
    let block_number = parse_u64(receipt["blockNumber"].as_str().context("no blockNumber")?)?;
    println!("  Transaction in L2 block {}", block_number);

    // 2. Get target block header + tx list
    let block: serde_json::Value = rpc(&client, l2_rpc, "eth_getBlockByNumber", &serde_json::json!([format!("0x{:x}", block_number), false])).await?;
    let tx_hashes: Vec<[u8; 32]> = block["transactions"].as_array().context("no txs")?
        .iter().map(|v| parse_hash(v.as_str().unwrap())).collect::<Result<_>>()?;
    assert!(tx_hashes.iter().any(|h| h == tx_hash), "tx not in block");

    let header_parent_hash = parse_hash(block["parentHash"].as_str().unwrap())?;
    let header_beneficiary = parse_addr(block["miner"].as_str().unwrap())?;
    let header_transactions_root = parse_hash(block["transactionsRoot"].as_str().unwrap())?;
    let header_gas_limit = parse_u64(block["gasLimit"].as_str().unwrap())?;
    let header_gas_used = parse_u64(block["gasUsed"].as_str().unwrap())?;
    let header_timestamp = parse_u64(block["timestamp"].as_str().unwrap())?;
    let header_mix_hash = parse_hash(block["mixHash"].as_str().unwrap())?;
    let header_base_fee = parse_u64(block["baseFeePerGas"].as_str().unwrap())?;

    // 3. Find which batch contains this block by scanning BlockCommit events on L1
    let total_committed = eth_call_u64(&client, l1_rpc, diamond_proxy, "0xdb1f0bf9").await?; // getTotalBatchesCommitted()
    println!("  Total committed batches: {}", total_committed);

    let commit_info = find_batch_for_block(&client, l1_rpc, diamond_proxy, block_number).await?;
    let batch_number = commit_info.batch_number;
    println!("  Block {} is in batch {} (blocks {}-{})", block_number, batch_number, commit_info.first_block_number, commit_info.last_block_number);

    // 4. Get storedBatchHash from L1
    let stored_batch_hash = get_stored_batch_hash(&client, l1_rpc, diamond_proxy, batch_number).await?;

    // 5. Verify StoredBatchInfo hash
    let computed = compute_stored_batch_hash(
        batch_number, &commit_info.new_state_commitment, commit_info.number_of_layer1_txs,
        &commit_info.priority_operations_hash, &commit_info.dependency_roots_rolling_hash,
        &commit_info.l2_to_l1_logs_root_hash, &commit_info.commitment,
    );
    assert_eq!(computed, stored_batch_hash, "StoredBatchInfo hash mismatch with L1");
    println!("  StoredBatchInfo hash verified against L1");

    // 6. Fetch 256 block hashes for the rolling window
    let last_bn = commit_info.last_block_number;
    let mut block_hashes_256 = Vec::with_capacity(256);
    let mut target_block_index = 0u32;

    for i in 0..256u64 {
        let bn = if last_bn >= 255 { last_bn - 255 + i } else if i >= 255 - last_bn { i - (255 - last_bn) } else { block_hashes_256.push([0u8; 32]); continue; };
        if bn == block_number { target_block_index = i as u32; }
        if bn == 0 { block_hashes_256.push([0u8; 32]); continue; }
        let bh = get_block_hash(&client, l2_rpc, bn).await.with_context(|| format!("block {bn}"))?;
        block_hashes_256.push(bh);
    }

    // 7. Compute block_hashes_blake
    let block_hashes_blake = {
        use blake2::Digest;
        let mut h = blake2::Blake2s256::new();
        for bh in &block_hashes_256 { h.update(bh); }
        let r = h.finalize();
        let mut out = [0u8; 32]; out.copy_from_slice(&r); out
    };

    // 8. Verify state commitment preimage
    {
        use blake2::Digest;
        let mut h = blake2::Blake2s256::new();
        h.update(&merkle_root);
        h.update(&leaf_count.to_be_bytes());
        h.update(&last_bn.to_be_bytes());
        h.update(&block_hashes_blake);
        h.update(&commit_info.last_block_timestamp.to_be_bytes());
        let r = h.finalize();
        let mut computed = [0u8; 32]; computed.copy_from_slice(&r);
        if computed != commit_info.new_state_commitment {
            bail!("State commitment preimage mismatch!\n  expected: 0x{}\n  computed: 0x{}\n  merkle_root: 0x{}\n  leaf_count: {}\n  block_number: {}\n  block_hashes_blake: 0x{}\n  timestamp: {}",
                hex::encode(commit_info.new_state_commitment), hex::encode(computed),
                hex::encode(merkle_root), leaf_count, last_bn,
                hex::encode(block_hashes_blake), commit_info.last_block_timestamp);
        }
        println!("  State commitment preimage verified");
    }

    Ok(Witness {
        stored_batch_hash, batch_number,
        state_commitment: commit_info.new_state_commitment,
        number_of_layer1_txs: commit_info.number_of_layer1_txs,
        priority_operations_hash: commit_info.priority_operations_hash,
        dependency_roots_rolling_hash: commit_info.dependency_roots_rolling_hash,
        l2_to_l1_logs_root_hash: commit_info.l2_to_l1_logs_root_hash,
        commitment: commit_info.commitment,
        merkle_root, leaf_count,
        last_block_number: last_bn, block_hashes_blake,
        last_block_timestamp: commit_info.last_block_timestamp,
        block_hashes_256, target_block_index, block_number,
        header_parent_hash, header_beneficiary, header_transactions_root,
        header_number: block_number, header_gas_limit, header_gas_used,
        header_timestamp, header_mix_hash, header_base_fee, tx_hashes,
    })
}

// ============================================================================
// L1 commit calldata parsing
// ============================================================================
#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub batch_number: u64,
    pub new_state_commitment: [u8; 32],
    pub number_of_layer1_txs: u64,
    pub priority_operations_hash: [u8; 32],
    pub dependency_roots_rolling_hash: [u8; 32],
    pub l2_to_l1_logs_root_hash: [u8; 32],
    pub commitment: [u8; 32],
    pub first_block_number: u64,
    pub last_block_number: u64,
    pub first_block_timestamp: u64,
    pub last_block_timestamp: u64,
}

async fn find_batch_for_block(client: &reqwest::Client, l1_rpc: &str, diamond: &str, target_block: u64) -> Result<CommitInfo> {
    // Get BlockCommit events: topic[1]=batchNumber, topic[2]=batchHash(state_commitment), topic[3]=commitment
    let logs: Vec<serde_json::Value> = rpc(client, l1_rpc, "eth_getLogs", &serde_json::json!([{
        "fromBlock": "0x1", "toBlock": "latest", "address": diamond,
        "topics": ["0x8f2916b2f2d78cc5890ead36c06c0f6d5d112c7e103589947e8e2f0d6eddb763"]
    }])).await?;

    for log in logs.iter().rev() {
        let tx_hash = log["transactionHash"].as_str().context("no txHash")?;
        let topics = log["topics"].as_array().context("no topics")?;
        let batch_num = parse_u64(topics[1].as_str().unwrap())?;
        // Extract commitment from event topic[3] (public_input_hash)
        let event_commitment = parse_hash(topics[3].as_str().unwrap())?;

        let tx: serde_json::Value = rpc(client, l1_rpc, "eth_getTransactionByHash", &serde_json::json!([tx_hash])).await?;
        let input_hex = tx["input"].as_str().context("no input")?;
        let calldata = hex::decode(input_hex.strip_prefix("0x").unwrap_or(input_hex))?;

        if let Ok(mut info) = parse_commit_calldata(&calldata, batch_num) {
            // Use the commitment from the event (guaranteed correct)
            info.commitment = event_commitment;
            if target_block >= info.first_block_number && target_block <= info.last_block_number {
                return Ok(info);
            }
        }
    }
    bail!("batch not found for block {target_block}");
}

fn parse_commit_calldata(calldata: &[u8], _batch_num: u64) -> Result<CommitInfo> {
    if calldata.len() < 4 || calldata[0..4] != [0x0d, 0xb9, 0xeb, 0x87] {
        bail!("not commitBatchesSharedBridge");
    }

    // commitBatchesSharedBridge(address, uint256, uint256, bytes)
    let bytes_offset = read_u256_as_usize(&calldata[100..132]) + 4;
    let bytes_len = read_u256_as_usize(&calldata[bytes_offset..bytes_offset + 32]);
    let commit_data = &calldata[bytes_offset + 32..bytes_offset + 32 + bytes_len];

    let version = commit_data[0];
    if version != 0x03 && version != 0x04 { bail!("unknown version {version}"); }
    let abi = &commit_data[1..];

    // Skip StoredBatchInfo (288 bytes), then parse CommitBatchInfo array
    let arr_offset = read_u256_as_usize(&abi[288..320]);
    let arr_count = read_u256_as_usize(&abi[arr_offset..arr_offset + 32]);
    if arr_count != 1 { bail!("expected 1 batch info, got {arr_count}"); }

    let item_rel_offset = read_u256_as_usize(&abi[arr_offset + 32..arr_offset + 64]);
    let p = arr_offset + 32 + item_rel_offset;

    // Parse CommitBatchInfoZKsyncOS fields
    // V30 layout (version 0x03):
    //  0: uint64 batchNumber
    //  1: bytes32 newStateCommitment
    //  2: uint256 numberOfLayer1Txs
    //  3: bytes32 priorityOperationsHash
    //  4: bytes32 dependencyRootsRollingHash
    //  5: bytes32 l2LogsTreeRoot
    //  6: L2DACommitmentScheme daCommitmentScheme
    //  7: bytes32 daCommitment
    //  8: uint64 firstBlockTimestamp
    //  9: uint64 firstBlockNumber
    // 10: uint64 lastBlockTimestamp
    // 11: uint64 lastBlockNumber
    // 12: uint256 chainId
    // 13: bytes operatorDAInput (offset)
    //
    // V31 layout (version 0x04):
    //  0: uint64 batchNumber
    //  1: bytes32 newStateCommitment
    //  2: uint256 numberOfLayer1Txs
    //  3: uint256 numberOfLayer2Txs
    //  4: bytes32 priorityOperationsHash
    //  5: bytes32 dependencyRootsRollingHash
    //  6: bytes32 l2LogsTreeRoot
    //  7: L2DACommitmentScheme daCommitmentScheme
    //  8: bytes32 daCommitment
    //  9: uint64 firstBlockTimestamp
    // 10: uint64 firstBlockNumber
    // 11: uint64 lastBlockTimestamp
    // 12: uint64 lastBlockNumber
    // 13: uint256 chainId
    // 14: bytes operatorDAInput (offset)
    // 15: uint256 slChainId

    let bn = read_u64(&abi[p..p + 32]);
    let new_state_commitment;
    let l1_txs;
    let l2_txs;
    let priority_ops_hash;
    let dep_roots_hash;
    let l2_logs_root;
    let _da_scheme;
    let da_commitment;
    let first_ts;
    let first_bn;
    let last_ts;
    let last_bn;
    let sl_chain_id;

    if version == 0x03 {
        // V30
        new_state_commitment = read_bytes32(&abi[p + 1*32..p + 2*32]);
        l1_txs = read_u64(&abi[p + 2*32..p + 3*32]);
        priority_ops_hash = read_bytes32(&abi[p + 3*32..p + 4*32]);
        dep_roots_hash = read_bytes32(&abi[p + 4*32..p + 5*32]);
        l2_logs_root = read_bytes32(&abi[p + 5*32..p + 6*32]);
        _da_scheme = abi[p + 6*32 + 31];
        da_commitment = read_bytes32(&abi[p + 7*32..p + 8*32]);
        first_ts = read_u64(&abi[p + 8*32..p + 9*32]);
        first_bn = read_u64(&abi[p + 9*32..p + 10*32]);
        last_ts = read_u64(&abi[p + 10*32..p + 11*32]);
        last_bn = read_u64(&abi[p + 11*32..p + 12*32]);
        l2_txs = 0;
        sl_chain_id = 0;
    } else {
        // V31
        new_state_commitment = read_bytes32(&abi[p + 1*32..p + 2*32]);
        l1_txs = read_u64(&abi[p + 2*32..p + 3*32]);
        l2_txs = read_u64(&abi[p + 3*32..p + 4*32]);
        priority_ops_hash = read_bytes32(&abi[p + 4*32..p + 5*32]);
        dep_roots_hash = read_bytes32(&abi[p + 5*32..p + 6*32]);
        l2_logs_root = read_bytes32(&abi[p + 6*32..p + 7*32]);
        _da_scheme = abi[p + 7*32 + 31];
        da_commitment = read_bytes32(&abi[p + 8*32..p + 9*32]);
        first_ts = read_u64(&abi[p + 9*32..p + 10*32]);
        first_bn = read_u64(&abi[p + 10*32..p + 11*32]);
        last_ts = read_u64(&abi[p + 11*32..p + 12*32]);
        last_bn = read_u64(&abi[p + 12*32..p + 13*32]);
        sl_chain_id = read_u64(&abi[p + 15*32..p + 16*32]);
    }

    // Compute commitment (public_input_hash)
    let commitment = {
        let mut buf = Vec::new();
        buf.extend_from_slice(&pad32_u64(6565)); // chain_id as uint256 -- TODO: make configurable
        buf.extend_from_slice(&first_ts.to_be_bytes());
        buf.extend_from_slice(&last_ts.to_be_bytes());
        buf.push(_da_scheme);
        buf.extend_from_slice(&da_commitment);
        buf.extend_from_slice(&pad32_u64(l1_txs));
        if version == 0x04 { buf.extend_from_slice(&pad32_u64(l2_txs)); }
        buf.extend_from_slice(&priority_ops_hash);
        buf.extend_from_slice(&l2_logs_root);
        buf.extend_from_slice(&[0u8; 32]); // upgrade_tx_hash
        buf.extend_from_slice(&dep_roots_hash);
        if version == 0x04 { buf.extend_from_slice(&pad32_u64(sl_chain_id)); }
        keccak256(&buf).0
    };

    Ok(CommitInfo {
        batch_number: bn, new_state_commitment, number_of_layer1_txs: l1_txs,
        priority_operations_hash: priority_ops_hash,
        dependency_roots_rolling_hash: dep_roots_hash,
        l2_to_l1_logs_root_hash: l2_logs_root, commitment,
        first_block_number: first_bn, last_block_number: last_bn,
        first_block_timestamp: first_ts, last_block_timestamp: last_ts,
    })
}

// ============================================================================
// Helpers
// ============================================================================
fn compute_stored_batch_hash(bn: u64, sc: &[u8;32], l1_txs: u64, poh: &[u8;32], drh: &[u8;32], l2lr: &[u8;32], comm: &[u8;32]) -> [u8; 32] {
    let mut buf = vec![0u8; 288];
    buf[24..32].copy_from_slice(&bn.to_be_bytes());
    buf[32..64].copy_from_slice(sc);
    buf[120..128].copy_from_slice(&l1_txs.to_be_bytes());
    buf[128..160].copy_from_slice(poh);
    buf[160..192].copy_from_slice(drh);
    buf[192..224].copy_from_slice(l2lr);
    buf[256..288].copy_from_slice(comm);
    keccak256(&buf).0
}

async fn get_stored_batch_hash(client: &reqwest::Client, l1: &str, diamond: &str, batch: u64) -> Result<[u8; 32]> {
    // storedBatchHash(uint256) selector: 0xb22dd78e
    let mut data = vec![0xb2, 0x2d, 0xd7, 0x8e];
    data.extend_from_slice(&pad32_u64(batch));
    let data_hex = format!("0x{}", hex::encode(&data));
    let resp: serde_json::Value = rpc(client, l1, "eth_call", &serde_json::json!([{"to": diamond, "data": data_hex}, "latest"])).await?;
    parse_hash(resp.as_str().context("not a string")?)
}

async fn eth_call_u64(client: &reqwest::Client, url: &str, to: &str, selector: &str) -> Result<u64> {
    let resp: serde_json::Value = rpc(client, url, "eth_call", &serde_json::json!([{"to": to, "data": selector}, "latest"])).await?;
    let bytes = hex::decode(resp.as_str().context("not string")?.strip_prefix("0x").unwrap())?;
    Ok(read_u64(&bytes))
}

async fn get_block_hash(client: &reqwest::Client, l2: &str, bn: u64) -> Result<[u8; 32]> {
    let block: serde_json::Value = rpc(client, l2, "eth_getBlockByNumber", &serde_json::json!([format!("0x{:x}", bn), false])).await?;
    parse_hash(block["hash"].as_str().context("no hash")?)
}

async fn rpc<T: serde::de::DeserializeOwned>(client: &reqwest::Client, url: &str, method: &str, params: &serde_json::Value) -> Result<T> {
    let body = serde_json::json!({"jsonrpc":"2.0","method":method,"params":params,"id":1});
    let resp: serde_json::Value = client.post(url).json(&body).send().await?.json().await?;
    if let Some(e) = resp.get("error") { bail!("RPC {method}: {e}"); }
    serde_json::from_value(resp.get("result").context(format!("no result from {method}"))?.clone()).context(format!("parse {method}"))
}

fn parse_hash(s: &str) -> Result<[u8; 32]> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))?.try_into().map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}
fn parse_addr(s: &str) -> Result<[u8; 20]> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))?.try_into().map_err(|_| anyhow::anyhow!("expected 20 bytes"))
}
fn parse_u64(s: &str) -> Result<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() { return Ok(0); }
    Ok(u64::from_str_radix(s, 16)?)
}
fn read_u64(data: &[u8]) -> u64 {
    if data.len() < 32 { return 0; }
    u64::from_be_bytes(data[24..32].try_into().unwrap())
}
fn read_bytes32(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32]; out.copy_from_slice(&data[..32]); out
}
fn read_u256_as_usize(data: &[u8]) -> usize {
    read_u64(data) as usize
}
fn pad32_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32]; out[24..32].copy_from_slice(&v.to_be_bytes()); out
}
