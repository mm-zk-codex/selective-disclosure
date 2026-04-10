use airbender_host::{Inputs, Program, Prover, Verifier};
use alloy_primitives::keccak256;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod fetch;
mod tree;

#[derive(Parser)]
#[command(name = "selective-disclosure", about = "ZK proof of transaction inclusion in a zkSync OS batch")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a verification key from the guest binary
    GenerateVk {
        /// Path to guest dist directory
        #[arg(long, default_value = "../guest/dist/app")]
        guest_dir: PathBuf,
        /// Output VK file
        #[arg(long, default_value = "vk.bin")]
        output: PathBuf,
        /// Use dev (fake) proof mode
        #[arg(long)]
        dev: bool,
    },

    /// Generate a proof that a transaction was included in a committed batch
    Prove {
        /// Transaction hash (0x-prefixed)
        #[arg(long)]
        tx_hash: String,
        /// Diamond proxy address on L1 (auto-discovered if omitted)
        #[arg(long)]
        diamond_proxy: Option<String>,
        /// L2 RPC URL
        #[arg(long, default_value = "http://localhost:5050")]
        l2_rpc: String,
        /// L1 RPC URL
        #[arg(long, default_value = "http://localhost:5010")]
        l1_rpc: String,
        /// Path to guest dist directory
        #[arg(long, default_value = "../guest/dist/app")]
        guest_dir: PathBuf,
        /// Output proof file
        #[arg(long, default_value = "proof.bin")]
        output: PathBuf,
        /// Output public data file
        #[arg(long, default_value = "public.json")]
        public_output: PathBuf,
        /// Use dev (fake) proof mode instead of real CPU proof
        #[arg(long)]
        dev: bool,
    },

    /// Verify a proof against a verification key and L1 state
    Verify {
        /// Proof file
        #[arg(long, default_value = "proof.bin")]
        proof: PathBuf,
        /// Verification key file
        #[arg(long, default_value = "vk.bin")]
        vk: PathBuf,
        /// Public data file (from prove step)
        #[arg(long, default_value = "public.json")]
        public_data: PathBuf,
        /// L1 RPC URL (to verify storedBatchHash on-chain)
        #[arg(long, default_value = "http://localhost:5010")]
        l1_rpc: String,
        /// Diamond proxy address on L1 (overrides public data)
        #[arg(long)]
        diamond_proxy: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::GenerateVk { guest_dir, output, dev } =>
            cmd_generate_vk(guest_dir, output, dev),
        Command::Prove { tx_hash, diamond_proxy, l2_rpc, l1_rpc, guest_dir, output, public_output, dev } =>
            cmd_prove(tx_hash, diamond_proxy, l2_rpc, l1_rpc, guest_dir, output, public_output, dev).await,
        Command::Verify { proof, vk, public_data, l1_rpc, diamond_proxy } =>
            cmd_verify(proof, vk, public_data, l1_rpc, diamond_proxy).await,
    }
}

// ============================================================================
// generate-vk
// ============================================================================
fn cmd_generate_vk(guest_dir: PathBuf, output: PathBuf, dev: bool) -> Result<()> {
    let guest_dir = resolve_path(&guest_dir);

    let vk = if dev {
        println!("Generating dev verification key...");
        let program = load_program(&guest_dir)?;
        let verifier = program.dev_verifier().build().map_err(anyhow_err)?;
        verifier.generate_vk().map_err(anyhow_err)?
    } else {
        println!("Generating verification key (CPU/Base level)...");
        let app_bin = guest_dir.join("app.bin");
        let unrolled_vk = airbender_host::compute_unrolled_vk(&app_bin, airbender_host::ProverLevel::Base)
            .map_err(anyhow_err)?;
        airbender_host::VerificationKey::RealUnrolled(
            airbender_host::RealUnrolledVerificationKey {
                level: airbender_host::ProverLevel::Base,
                vk: unrolled_vk,
            },
        )
    };

    write_bincode(&output, &vk)?;
    println!("VK written to {}", output.display());
    Ok(())
}

// ============================================================================
// prove
// ============================================================================
async fn cmd_prove(
    tx_hash_str: String, diamond_proxy_override: Option<String>,
    l2_rpc: String, l1_rpc: String,
    guest_dir: PathBuf, output: PathBuf, public_output: PathBuf,
    dev: bool,
) -> Result<()> {
    let tx_hash = parse_hash32(&tx_hash_str)?;
    let guest_dir = resolve_path(&guest_dir);
    let client = reqwest::Client::new();

    println!("=== Selective Disclosure Prover{} ===\n", if dev { " (dev)" } else { "" });
    println!("Target tx: 0x{}", hex::encode(tx_hash));

    // 1. Discover diamond proxy if not provided
    let diamond_proxy = match diamond_proxy_override {
        Some(dp) => dp,
        None => {
            println!("\n  Auto-discovering diamond proxy...");
            discover_diamond_proxy(&client, &l2_rpc, &l1_rpc).await?
        }
    };
    println!("  Diamond proxy: {}", diamond_proxy);

    // 2. Fetch witness
    println!("\n[1/3] Fetching witness data...");
    let batch_number = fetch::find_batch_number(&client, &l1_rpc, &l2_rpc, &diamond_proxy, &tx_hash).await?;

    println!("  Fetching state preimage via zks_getProof...");
    let preimage = tree::fetch_state_preimage(&client, &l2_rpc, batch_number).await
        .context("failed to fetch state preimage")?;
    println!("  merkle_root: 0x{}", hex::encode(preimage.merkle_root));
    println!("  leaf_count: {}", preimage.leaf_count);

    let w = fetch::fetch_witness(&l1_rpc, &l2_rpc, &diamond_proxy, &tx_hash, &preimage).await
        .context("fetch witness")?;
    println!("  Batch: {}, Block: {}, Txs: {}", w.batch_number, w.block_number, w.tx_hashes.len());
    println!("  storedBatchHash: 0x{}", hex::encode(w.stored_batch_hash));

    // 3. Build inputs and prove
    println!("\n[2/3] Generating {}proof...", if dev { "dev " } else { "CPU " });
    let inputs = build_inputs(&w, &tx_hash)?;
    let program = load_program(&guest_dir)?;

    let result = if dev {
        let prover = program.dev_prover().build().map_err(anyhow_err)?;
        prover.prove(inputs.words()).map_err(anyhow_err)?
    } else {
        let prover = program.cpu_prover().build().map_err(anyhow_err)?;
        prover.prove(inputs.words()).map_err(anyhow_err)?
    };
    println!("  Proof generated! Cycles: {}", result.cycles);

    // Verify output commitment
    let expected_hash = keccak256([w.stored_batch_hash, tx_hash].concat());
    let expected_words = to_u32x8(&expected_hash.0);
    assert_eq!(&result.receipt.output[..8], &expected_words, "output mismatch");

    // 4. Save proof and public data
    println!("\n[3/3] Saving...");
    write_bincode(&output, &result.proof)?;
    println!("  Proof written to {}", output.display());

    let public_data = serde_json::json!({
        "batch_number": w.batch_number,
        "stored_batch_hash": format!("0x{}", hex::encode(w.stored_batch_hash)),
        "tx_hash": format!("0x{}", hex::encode(tx_hash)),
        "diamond_proxy": diamond_proxy,
        "output": format!("0x{}", hex::encode(&expected_hash.0)),
    });
    std::fs::write(&public_output, serde_json::to_string_pretty(&public_data)?)?;
    println!("  Public data written to {}", public_output.display());

    println!("\n=== Done. Verify with: ===");
    println!("  selective-disclosure verify --proof {} --vk vk.bin --public-data {}",
        output.display(), public_output.display());
    Ok(())
}

// ============================================================================
// verify
// ============================================================================
async fn cmd_verify(
    proof_path: PathBuf, vk_path: PathBuf, public_data_path: PathBuf,
    l1_rpc: String, diamond_proxy_override: Option<String>,
) -> Result<()> {
    println!("=== Selective Disclosure Verifier ===\n");

    // 1. Load proof, VK, public data
    let proof: airbender_host::Proof = read_bincode(&proof_path)
        .with_context(|| format!("loading proof from {}", proof_path.display()))?;
    let vk: airbender_host::VerificationKey = read_bincode(&vk_path)
        .with_context(|| format!("loading VK from {}", vk_path.display()))?;
    let public_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&public_data_path)
            .with_context(|| format!("loading public data from {}", public_data_path.display()))?,
    )?;

    let batch_number: u64 = public_json["batch_number"].as_u64().context("no batch_number")?;
    let stored_batch_hash = parse_hash32(public_json["stored_batch_hash"].as_str().context("no stored_batch_hash")?)?;
    let tx_hash = parse_hash32(public_json["tx_hash"].as_str().context("no tx_hash")?)?;
    let diamond_proxy = diamond_proxy_override
        .or_else(|| public_json["diamond_proxy"].as_str().map(String::from))
        .context("no diamond_proxy in public data or CLI")?;

    println!("  Batch: {}", batch_number);
    println!("  Tx: 0x{}", hex::encode(tx_hash));
    println!("  storedBatchHash: 0x{}", hex::encode(stored_batch_hash));

    // 2. Verify proof against VK
    println!("\n[1/2] Verifying proof...");
    let expected_hash = keccak256([stored_batch_hash, tx_hash].concat());
    let expected_words = to_u32x8(&expected_hash.0);

    match &proof {
        airbender_host::Proof::Real(real_proof) => {
            airbender_host::verify_real_proof_with_vk(
                real_proof, &vk, Some(&expected_words),
            ).map_err(anyhow_err)?;
            println!("  Cryptographic proof verified against VK");
        }
        airbender_host::Proof::Dev(dev_proof) => {
            println!("  (dev proof - checking output commitment only)");
            if dev_proof.receipt.output[..8] != expected_words {
                bail!("Proof output mismatch");
            }
            match &vk {
                airbender_host::VerificationKey::Dev(dev_vk) => {
                    if dev_vk.app_bin_hash != dev_proof.app_bin_hash {
                        bail!("VK app_bin_hash does not match proof");
                    }
                }
                _ => bail!("VK type doesn't match proof type (expected Dev)"),
            }
            println!("  Dev proof output and VK verified");
        }
    }

    // 3. Verify storedBatchHash against L1
    println!("\n[2/2] Verifying against L1...");
    let client = reqwest::Client::new();
    let l1_hash = fetch::get_stored_batch_hash_pub(&client, &l1_rpc, &diamond_proxy, batch_number).await
        .context("failed to query L1")?;

    if l1_hash != stored_batch_hash {
        bail!("L1 mismatch! storedBatchHash({batch_number}) on L1 is 0x{}, but proof claims 0x{}",
            hex::encode(l1_hash), hex::encode(stored_batch_hash));
    }
    println!("  storedBatchHash({}) matches L1 at {}", batch_number, diamond_proxy);

    println!("\n=== VERIFIED: tx 0x{} was included in batch {} ===", hex::encode(tx_hash), batch_number);
    Ok(())
}

// ============================================================================
// Diamond proxy auto-discovery
// ============================================================================
async fn discover_diamond_proxy(client: &reqwest::Client, l2_rpc: &str, l1_rpc: &str) -> Result<String> {
    // 1. Get bridgehub from L2
    let bridgehub: String = rpc_call(client, l2_rpc, "zks_getBridgehubContract", &serde_json::json!([])).await
        .context("zks_getBridgehubContract")?;
    println!("  Bridgehub: {}", bridgehub);

    // 2. Get chain ID from L2
    let chain_id_hex: String = rpc_call(client, l2_rpc, "eth_chainId", &serde_json::json!([])).await
        .context("eth_chainId")?;
    let chain_id = u64::from_str_radix(chain_id_hex.strip_prefix("0x").unwrap_or(&chain_id_hex), 16)?;
    println!("  Chain ID: {}", chain_id);

    // 3. Call bridgehub.getZKChain(chainId) on L1
    // Selector: keccak256("getZKChain(uint256)")[:4] = 0xe680c4c1
    let mut calldata = vec![0xe6, 0x80, 0xc4, 0xc1];
    calldata.extend_from_slice(&pad32_u64(chain_id));
    let data_hex = format!("0x{}", hex::encode(&calldata));

    let resp: String = rpc_call(client, l1_rpc, "eth_call",
        &serde_json::json!([{"to": bridgehub, "data": data_hex}, "latest"]),
    ).await.context("bridgehub.getZKChain")?;

    // Response is an ABI-encoded address (32 bytes, last 20 are the address)
    let bytes = hex::decode(resp.strip_prefix("0x").unwrap_or(&resp))?;
    if bytes.len() < 32 {
        bail!("unexpected response from getZKChain");
    }
    let address = format!("0x{}", hex::encode(&bytes[12..32]));
    Ok(address)
}

async fn rpc_call<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client, url: &str, method: &str, params: &serde_json::Value,
) -> Result<T> {
    let body = serde_json::json!({"jsonrpc":"2.0","method":method,"params":params,"id":1});
    let resp: serde_json::Value = client.post(url).json(&body).send().await?.json().await?;
    if let Some(e) = resp.get("error") { bail!("RPC {method}: {e}"); }
    serde_json::from_value(resp.get("result").context(format!("no result from {method}"))?.clone())
        .context(format!("parse {method}"))
}

// ============================================================================
// Shared helpers
// ============================================================================
fn build_inputs(w: &fetch::Witness, tx_hash: &[u8; 32]) -> Result<Inputs> {
    let mut inputs = Inputs::new();
    inputs.push(&w.stored_batch_hash)?;
    inputs.push(tx_hash)?;
    inputs.push(&w.batch_number)?;
    inputs.push(&w.state_commitment)?;
    inputs.push(&w.number_of_layer1_txs)?;
    inputs.push(&w.priority_operations_hash)?;
    inputs.push(&w.dependency_roots_rolling_hash)?;
    inputs.push(&w.l2_to_l1_logs_root_hash)?;
    inputs.push(&w.commitment)?;
    inputs.push(&w.merkle_root)?;
    inputs.push(&w.leaf_count)?;
    inputs.push(&w.last_block_number)?;
    inputs.push(&w.block_hashes_blake)?;
    inputs.push(&w.last_block_timestamp)?;
    inputs.push(&256u32)?;
    inputs.push(&w.target_block_index)?;
    for bh in &w.block_hashes_256 { inputs.push(bh)?; }
    inputs.push(&w.header_parent_hash)?;
    inputs.push(&w.header_beneficiary)?;
    inputs.push(&w.header_transactions_root)?;
    inputs.push(&w.header_number)?;
    inputs.push(&w.header_gas_limit)?;
    inputs.push(&w.header_gas_used)?;
    inputs.push(&w.header_timestamp)?;
    inputs.push(&w.header_mix_hash)?;
    inputs.push(&w.header_base_fee)?;
    inputs.push(&(w.tx_hashes.len() as u32))?;
    for th in &w.tx_hashes { inputs.push(th)?; }
    Ok(inputs)
}

fn load_program(guest_dir: &PathBuf) -> Result<Program> {
    Program::load(guest_dir).map_err(|e| anyhow::anyhow!("load guest: {e}"))
}

fn resolve_path(p: &PathBuf) -> PathBuf {
    if p.is_relative() { PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(p) } else { p.clone() }
}

fn write_bincode<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    let encoded = bincode::serde::encode_to_vec(value, bincode::config::standard())?;
    std::fs::write(path, encoded)?;
    Ok(())
}

fn read_bincode<T: serde::de::DeserializeOwned>(path: &PathBuf) -> Result<T> {
    let bytes = std::fs::read(path)?;
    let (decoded, _): (T, usize) = bincode::serde::decode_from_slice(&bytes, bincode::config::standard())?;
    Ok(decoded)
}

fn parse_hash32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s))?
        .try_into().map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}

fn to_u32x8(h: &[u8; 32]) -> [u32; 8] {
    let mut r = [0u32; 8];
    for i in 0..8 { r[i] = u32::from_le_bytes([h[i*4], h[i*4+1], h[i*4+2], h[i*4+3]]); }
    r
}

fn pad32_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&v.to_be_bytes());
    out
}

fn anyhow_err(e: impl std::fmt::Display) -> anyhow::Error { anyhow::anyhow!("{e}") }
