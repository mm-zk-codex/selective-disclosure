//! Extract merkle_root and leaf_count via the `zks_getProof` RPC endpoint.
//!
//! The endpoint returns a `StateCommitmentPreimage` (which has leaf_count as `nextFreeSlot`)
//! and a storage Merkle proof. We reconstruct `root_hash` by verifying the Merkle proof
//! from a leaf up to the root using Blake2s-256.

use anyhow::{Context, Result, bail};
use blake2::Digest;

const TREE_DEPTH: u8 = 64;

/// Fetch merkle_root and leaf_count for a given batch from the L2 node via `zks_getProof`.
pub async fn fetch_tree_preimage(
    client: &reqwest::Client,
    l2_rpc: &str,
    batch_number: u64,
) -> Result<([u8; 32], u64)> {
    // Call zks_getProof with a dummy address/key - we just need the preimage and proof structure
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

    // Extract leaf_count from stateCommitmentPreimage.nextFreeSlot
    let preimage = result.get("stateCommitmentPreimage").context("no stateCommitmentPreimage")?;
    let leaf_count = parse_hex_u64(preimage["nextFreeSlot"].as_str().context("no nextFreeSlot")?)?;

    // Extract the storage proof and reconstruct root_hash
    let proofs = result["storageProofs"].as_array().context("no storageProofs")?;
    let proof = proofs.first().context("empty storageProofs array")?;
    let root_hash = reconstruct_root_from_proof(&proof["proof"])?;

    Ok((root_hash, leaf_count))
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
            // Use the left neighbor proof (either neighbor leads to the same root)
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

/// Walk the Merkle proof from leaf to root, computing each intermediate hash.
fn compute_root_from_leaf(
    index: u64,
    key: &[u8; 32],
    value: &[u8; 32],
    next_index: u64,
    siblings: &[[u8; 32]],
) -> Result<[u8; 32]> {
    // Compute leaf hash: Blake2s(key || value || next_index_le8)
    let mut leaf_data = [0u8; 72];
    leaf_data[..32].copy_from_slice(key);
    leaf_data[32..64].copy_from_slice(value);
    leaf_data[64..72].copy_from_slice(&next_index.to_le_bytes());
    let mut hash = blake2s_hash(&leaf_data);

    // Walk up the tree for TREE_DEPTH levels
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
    let mut h = blake2::Blake2s256::new();
    h.update(data);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

fn blake2s_compress(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake2::Blake2s256::new();
    h.update(left);
    h.update(right);
    let r = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&r);
    out
}

fn empty_subtree_hash(depth: u8) -> [u8; 32] {
    // Empty leaf = Blake2s([0u8; 72])
    let empty_leaf = blake2s_hash(&[0u8; 72]);
    let mut hash = empty_leaf;
    for _ in 0..depth {
        hash = blake2s_compress(&hash, &hash);
    }
    hash
}

fn parse_hash(s: &str) -> Result<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}

fn parse_hex_u64(s: &str) -> Result<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() { return Ok(0); }
    Ok(u64::from_str_radix(s, 16)?)
}

fn parse_siblings(arr: &[serde_json::Value]) -> Result<Vec<[u8; 32]>> {
    arr.iter()
        .map(|v| parse_hash(v.as_str().context("sibling not a string")?))
        .collect()
}
