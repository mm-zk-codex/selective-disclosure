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
    _l1_rpc: &str,
    l2_rpc: &str,
    _diamond_proxy: &str,
    tx_hash: &[u8; 32],
) -> Result<u64> {
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));
    let receipt: serde_json::Value = rpc(client, l2_rpc, "eth_getTransactionReceipt", &serde_json::json!([tx_hash_hex])).await?;
    let block_number = parse_u64(receipt["blockNumber"].as_str().context("no blockNumber")?)?;
    println!("  Transaction in L2 block {}", block_number);

    let batch = get_batch_by_block(client, l2_rpc, block_number).await?;
    println!("  Block {} is in batch {} (blocks {}-{})", block_number, batch.batch_number,
        batch.first_block_number, batch.last_block_number);
    Ok(batch.batch_number)
}

pub async fn fetch_witness(
    l1_rpc: &str,
    l2_rpc: &str,
    diamond_proxy: &str,
    tx_hash: &[u8; 32],
    state_preimage: &crate::tree::StatePreimage,
) -> Result<Witness> {
    let client = reqwest::Client::new();
    let tx_hash_hex = format!("0x{}", hex::encode(tx_hash));

    let merkle_root = state_preimage.merkle_root;
    let leaf_count = state_preimage.leaf_count;
    let block_hashes_blake = state_preimage.block_hashes_blake;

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

    // 3. Get batch info from L2
    let batch = get_batch_by_block(&client, l2_rpc, block_number).await?;
    let batch_number = batch.batch_number;
    println!("  Block {} is in batch {} (blocks {}-{})", block_number, batch_number,
        batch.first_block_number, batch.last_block_number);

    // 4. Get storedBatchHash from L1
    let stored_batch_hash = get_stored_batch_hash(&client, l1_rpc, diamond_proxy, batch_number).await?;

    // 5. Verify StoredBatchInfo hash
    let computed = compute_stored_batch_hash(
        batch_number, &batch.state_commitment, batch.number_of_layer1_txs,
        &batch.priority_operations_hash, &batch.dependency_roots_rolling_hash,
        &batch.l2_to_l1_logs_root_hash, &batch.commitment,
    );
    if computed != stored_batch_hash {
        bail!("StoredBatchInfo hash mismatch with L1:\n  L1:       0x{}\n  computed: 0x{}",
            hex::encode(stored_batch_hash), hex::encode(computed));
    }
    println!("  StoredBatchInfo hash verified against L1");

    // 6. Verify state commitment preimage (all fields from zks_getProof RPC)
    let last_bn = state_preimage.block_number;
    {
        use blake2::Digest;
        let mut h = blake2::Blake2s256::new();
        h.update(&merkle_root);
        h.update(&leaf_count.to_be_bytes());
        h.update(&last_bn.to_be_bytes());
        h.update(&block_hashes_blake);
        h.update(&state_preimage.timestamp.to_be_bytes());
        let r = h.finalize();
        let mut computed_sc = [0u8; 32]; computed_sc.copy_from_slice(&r);
        if computed_sc != batch.state_commitment {
            bail!("State commitment preimage mismatch!\n  expected: 0x{}\n  computed: 0x{}",
                hex::encode(batch.state_commitment), hex::encode(computed_sc));
        }
        println!("  State commitment preimage verified");
    }

    // 7. Fetch 256 block hashes for the rolling window
    let mut block_hashes_256 = Vec::with_capacity(256);
    let mut target_block_index = 0u32;

    for i in 0..256u64 {
        let bn = if last_bn >= 255 { last_bn - 255 + i } else if i >= 255 - last_bn { i - (255 - last_bn) } else { block_hashes_256.push([0u8; 32]); continue; };
        if bn == block_number { target_block_index = i as u32; }
        let bh = get_block_hash(&client, l2_rpc, bn).await.with_context(|| format!("block {bn}"))?;
        block_hashes_256.push(bh);
    }

    Ok(Witness {
        stored_batch_hash, batch_number,
        state_commitment: batch.state_commitment,
        number_of_layer1_txs: batch.number_of_layer1_txs,
        priority_operations_hash: batch.priority_operations_hash,
        dependency_roots_rolling_hash: batch.dependency_roots_rolling_hash,
        l2_to_l1_logs_root_hash: batch.l2_to_l1_logs_root_hash,
        commitment: batch.commitment,
        merkle_root, leaf_count,
        last_block_number: last_bn, block_hashes_blake,
        last_block_timestamp: state_preimage.timestamp,
        block_hashes_256, target_block_index, block_number,
        header_parent_hash, header_beneficiary, header_transactions_root,
        header_number: block_number, header_gas_limit, header_gas_used,
        header_timestamp, header_mix_hash, header_base_fee, tx_hashes,
    })
}

// ============================================================================
// Batch info from L2 RPC (unstable_getBatchByBlockNumber)
// ============================================================================
#[derive(Debug, Clone)]
pub struct BatchInfo {
    pub batch_number: u64,
    pub state_commitment: [u8; 32],
    pub number_of_layer1_txs: u64,
    pub priority_operations_hash: [u8; 32],
    pub dependency_roots_rolling_hash: [u8; 32],
    pub l2_to_l1_logs_root_hash: [u8; 32],
    pub commitment: [u8; 32],
    pub first_block_number: u64,
    pub last_block_number: u64,
}

async fn get_batch_by_block(client: &reqwest::Client, l2_rpc: &str, block_number: u64) -> Result<BatchInfo> {
    let resp: serde_json::Value = rpc(client, l2_rpc, "unstable_getBatchByBlockNumber",
        &serde_json::json!([block_number])).await
        .context("unstable_getBatchByBlockNumber")?;

    let bi = &resp["batch_info"];
    let br = &resp["block_range"];

    Ok(BatchInfo {
        batch_number: bi["batch_number"].as_u64().context("no batch_number")?,
        state_commitment: parse_hash(bi["state_commitment"].as_str().context("no state_commitment")?)?,
        number_of_layer1_txs: bi["number_of_layer1_txs"].as_u64().context("no l1 txs")?,
        priority_operations_hash: parse_hash(bi["priority_operations_hash"].as_str().context("no poh")?)?,
        dependency_roots_rolling_hash: parse_hash(bi["dependency_roots_rolling_hash"].as_str().context("no drh")?)?,
        l2_to_l1_logs_root_hash: parse_hash(bi["l2_to_l1_logs_root_hash"].as_str().context("no l2lr")?)?,
        commitment: parse_hash(bi["commitment"].as_str().context("no commitment")?)?,
        first_block_number: br["start"].as_u64().context("no start")?,
        last_block_number: br["end"].as_u64().context("no end")?,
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

/// Public entry point for the verifier to check storedBatchHash on L1.
pub async fn get_stored_batch_hash_pub(client: &reqwest::Client, l1: &str, diamond: &str, batch: u64) -> Result<[u8; 32]> {
    get_stored_batch_hash(client, l1, diamond, batch).await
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
