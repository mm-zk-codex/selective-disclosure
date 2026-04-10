//! Extract the full state commitment preimage via `zks_getProof` RPC.
//!
//! The endpoint returns `stateCommitmentPreimage` (leaf_count, block_number,
//! last256BlockHashesBlake, lastBlockTimestamp) and a storage Merkle proof from
//! which we reconstruct `root_hash` by walking the Blake2s proof path.

use anyhow::{Context, Result, bail};
use blake2::Digest;

const TREE_DEPTH: u8 = 64;

/// Everything needed for the state commitment: Blake2s(root || leaf_count || block_num || hashes_blake || timestamp)
pub struct StatePreimage {
    pub merkle_root: [u8; 32],
    pub leaf_count: u64,
    pub block_number: u64,
    pub block_hashes_blake: [u8; 32],
    pub timestamp: u64,
}

/// Fetch the full state commitment preimage for a given batch.
pub async fn fetch_state_preimage(
    client: &reqwest::Client,
    l2_rpc: &str,
    batch_number: u64,
) -> Result<StatePreimage> {
    let dummy_address = "0x0000000000000000000000000000000000000001";
    let dummy_key = "0x0000000000000000000000000000000000000000000000000000000000000000";

    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "zks_getProof",
        "params": [dummy_address, [dummy_key], batch_number],
        "id": 1,
    });
    let resp: serde_json::Value = client.post(l2_rpc).json(&body).send().await?.json().await?;

    if let Some(err) = resp.get("error") {
        bail!("zks_getProof RPC error: {}", err);
    }
    let result = resp.get("result")
        .and_then(|r| if r.is_null() { None } else { Some(r) })
        .context("zks_getProof returned null (batch may not be indexed yet)")?;

    // All preimage fields come directly from the response
    let preimage = result.get("stateCommitmentPreimage").context("no stateCommitmentPreimage")?;
    let leaf_count = parse_hex_u64(preimage["nextFreeSlot"].as_str().context("no nextFreeSlot")?)?;
    let block_number = parse_hex_u64(preimage["blockNumber"].as_str().context("no blockNumber")?)?;
    let block_hashes_blake = parse_hash(preimage["last256BlockHashesBlake"].as_str().context("no last256BlockHashesBlake")?)?;
    let timestamp = parse_hex_u64(preimage["lastBlockTimestamp"].as_str().context("no lastBlockTimestamp")?)?;

    // Reconstruct root_hash from the storage proof siblings
    let proofs = result["storageProofs"].as_array().context("no storageProofs")?;
    let proof = proofs.first().context("empty storageProofs array")?;
    let merkle_root = reconstruct_root_from_proof(&proof["proof"])?;

    Ok(StatePreimage { merkle_root, leaf_count, block_number, block_hashes_blake, timestamp })
}

/// Reconstruct the Merkle tree root hash from a storage slot proof.
fn reconstruct_root_from_proof(proof: &serde_json::Value) -> Result<[u8; 32]> {
    let proof_type = proof["type"].as_str().context("no proof type")?;

    match proof_type {
        "existing" => {
            let index = proof["index"].as_u64().context("no index")?;
            let value = parse_hash(proof["value"].as_str().context("no value")?)?;
            let next_index = proof["nextIndex"].as_u64().context("no nextIndex")?;
            let leaf_key = parse_hash(proof["leafKey"].as_str().context("no leafKey")?)?;
            let siblings = parse_siblings(proof["siblings"].as_array().context("no siblings")?)?;
            compute_root_from_leaf(index, &leaf_key, &value, next_index, &siblings)
        }
        "nonExisting" => {
            let neighbor = proof.get("leftNeighbor").context("no leftNeighbor")?;
            let index = neighbor["index"].as_u64().context("no index")?;
            let value = parse_hash(neighbor["value"].as_str().context("no value")?)?;
            let next_index = neighbor["nextIndex"].as_u64().context("no nextIndex")?;
            let leaf_key = parse_hash(neighbor["leafKey"].as_str().context("no leafKey")?)?;
            let siblings = parse_siblings(neighbor["siblings"].as_array().context("no siblings")?)?;
            compute_root_from_leaf(index, &leaf_key, &value, next_index, &siblings)
        }
        other => bail!("unknown proof type: {other}"),
    }
}

fn compute_root_from_leaf(
    index: u64, key: &[u8; 32], value: &[u8; 32], next_index: u64, siblings: &[[u8; 32]],
) -> Result<[u8; 32]> {
    let mut leaf_data = [0u8; 72];
    leaf_data[..32].copy_from_slice(key);
    leaf_data[32..64].copy_from_slice(value);
    leaf_data[64..72].copy_from_slice(&next_index.to_le_bytes());
    let mut hash = blake2s_hash(&leaf_data);

    let mut idx = index;
    for depth in 0..TREE_DEPTH {
        let sibling = if (depth as usize) < siblings.len() {
            siblings[depth as usize]
        } else {
            empty_subtree_hash(depth)
        };
        hash = if idx % 2 == 0 {
            blake2s_compress(&hash, &sibling)
        } else {
            blake2s_compress(&sibling, &hash)
        };
        idx /= 2;
    }
    Ok(hash)
}

fn blake2s_hash(data: &[u8]) -> [u8; 32] {
    let r = blake2::Blake2s256::digest(data);
    let mut out = [0u8; 32]; out.copy_from_slice(&r); out
}

fn blake2s_compress(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake2::Blake2s256::new();
    h.update(left); h.update(right);
    let r = h.finalize();
    let mut out = [0u8; 32]; out.copy_from_slice(&r); out
}

fn empty_subtree_hash(depth: u8) -> [u8; 32] {
    let mut hash = blake2s_hash(&[0u8; 72]); // empty leaf
    for _ in 0..depth { hash = blake2s_compress(&hash, &hash); }
    hash
}

fn parse_hash(s: &str) -> Result<[u8; 32]> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))?
        .try_into().map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}

fn parse_hex_u64(s: &str) -> Result<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() { return Ok(0); }
    Ok(u64::from_str_radix(s, 16)?)
}

fn parse_siblings(arr: &[serde_json::Value]) -> Result<Vec<[u8; 32]>> {
    arr.iter().map(|v| parse_hash(v.as_str().context("sibling not a string")?)).collect()
}
