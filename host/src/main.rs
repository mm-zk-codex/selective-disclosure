use airbender_host::{Inputs, Program, Prover, Runner, Verifier, VerificationRequest};
use alloy_primitives::keccak256;
use anyhow::{Context, Result, bail};
use clap::Parser;
use std::path::PathBuf;

mod fetch;
mod tree;

#[derive(Parser)]
#[command(name = "selective-disclosure", about = "Prove transaction inclusion in a zkSync OS batch")]
struct Cli {
    /// Transaction hash to prove (0x-prefixed)
    #[arg(long)]
    tx_hash: String,

    /// Merkle tree root hash (0x-prefixed). Auto-fetched via zks_getProof if omitted.
    #[arg(long)]
    merkle_root: Option<String>,

    /// Merkle tree leaf count. Auto-fetched via zks_getProof if omitted.
    #[arg(long)]
    leaf_count: Option<u64>,

    /// L2 RPC URL
    #[arg(long, default_value = "http://localhost:5050")]
    l2_rpc: String,

    /// L1 RPC URL
    #[arg(long, default_value = "http://localhost:5010")]
    l1_rpc: String,

    /// Diamond proxy address on L1
    #[arg(long)]
    diamond_proxy: String,

    /// Only simulate (don't generate real proof)
    #[arg(long)]
    run_only: bool,

    /// Path to guest dist directory
    #[arg(long, default_value = "../guest/dist/app")]
    guest_dir: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let tx_hash = parse_hash32(&cli.tx_hash)?;

    println!("=== Selective Disclosure Proof Generator ===\n");
    println!("Target tx: 0x{}", hex::encode(tx_hash));

    // 1. Fetch witness data
    println!("\n[1/4] Fetching witness data...");
    let client = reqwest::Client::new();

    // First do a partial fetch to find the batch number (needed for zks_getProof)
    let batch_number = fetch::find_batch_number(&client, &cli.l1_rpc, &cli.l2_rpc, &cli.diamond_proxy, &tx_hash).await
        .context("find batch")?;

    // Resolve full state commitment preimage (via zks_getProof or CLI flags)
    let preimage = resolve_tree_preimage(&cli, &client, batch_number).await?;
    println!("  merkle_root: 0x{}", hex::encode(preimage.merkle_root));
    println!("  leaf_count: {}", preimage.leaf_count);

    let w = fetch::fetch_witness(
        &cli.l1_rpc, &cli.l2_rpc, &cli.diamond_proxy,
        &tx_hash, &preimage,
    ).await.context("fetch witness")?;

    println!("  Batch: {}, Block: {}, Txs in block: {}", w.batch_number, w.block_number, w.tx_hashes.len());
    println!("  storedBatchHash: 0x{}", hex::encode(w.stored_batch_hash));

    // 2. Build circuit inputs
    println!("\n[2/4] Preparing circuit inputs...");
    let mut inputs = Inputs::new();

    inputs.push(&w.stored_batch_hash)?;
    inputs.push(&tx_hash)?;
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

    // 3. Load guest and execute
    let guest_dir = if cli.guest_dir.is_relative() {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(&cli.guest_dir)
    } else {
        cli.guest_dir.clone()
    };
    let program = Program::load(&guest_dir).map_err(|e| anyhow::anyhow!("{e}"))?;

    println!("\n[3/4] Running circuit...");
    let runner = program.transpiler_runner().build().map_err(|e| anyhow::anyhow!("{e}"))?;
    let execution = runner.run(inputs.words()).map_err(|e| anyhow::anyhow!("{e}"))?;

    let expected_hash = keccak256([w.stored_batch_hash, tx_hash].concat());
    let expected_words = to_u32x8(&expected_hash.0);
    assert_eq!(&execution.receipt.output[..8], &expected_words, "output mismatch");

    println!("  Execution OK! Cycles: {}", execution.cycles_executed);
    println!("  Output: 0x{}", words_to_hex(&execution.receipt.output));

    if cli.run_only {
        println!("\n=== Simulation complete (--run-only) ===");
        println!("\nVerification: storedBatchHash({}) on L1 diamond proxy {} == 0x{}",
            w.batch_number, cli.diamond_proxy, hex::encode(w.stored_batch_hash));
        return Ok(());
    }

    // 4. Generate proof
    println!("\n[4/4] Generating proof...");
    let prover = program.dev_prover().build().map_err(|e| anyhow::anyhow!("{e}"))?;
    let result = prover.prove(inputs.words()).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("  Proof generated! Cycles: {}", result.cycles);

    let verifier = program.dev_verifier().build().map_err(|e| anyhow::anyhow!("{e}"))?;
    let vk = verifier.generate_vk().map_err(|e| anyhow::anyhow!("{e}"))?;
    verifier.verify(
        &result.proof, &vk,
        VerificationRequest::dev(inputs.words(), &expected_words),
    ).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("  Proof verified!");

    println!("\n=== Proof generation complete ===");
    Ok(())
}

async fn resolve_tree_preimage(cli: &Cli, client: &reqwest::Client, batch_number: u64) -> Result<tree::StatePreimage> {
    if let (Some(mr), Some(lc)) = (&cli.merkle_root, cli.leaf_count) {
        // Manual mode: caller must also provide block_hashes_blake and timestamp externally.
        // For now, still fetch the rest from zks_getProof.
        println!("  Using manual merkle_root/leaf_count, fetching rest via zks_getProof...");
        let mut preimage = tree::fetch_state_preimage(client, &cli.l2_rpc, batch_number).await
            .context("failed to fetch tree preimage via zks_getProof")?;
        preimage.merkle_root = parse_hash32(mr)?;
        preimage.leaf_count = lc;
        return Ok(preimage);
    }

    println!("  Fetching state preimage via zks_getProof...");
    tree::fetch_state_preimage(client, &cli.l2_rpc, batch_number).await
        .context("failed to fetch state preimage via zks_getProof")
}

async fn fetch_rpc(client: &reqwest::Client, url: &str, method: &str, params: &serde_json::Value) -> Result<serde_json::Value> {
    let body = serde_json::json!({"jsonrpc":"2.0","method":method,"params":params,"id":1});
    let resp: serde_json::Value = client.post(url).json(&body).send().await?.json().await?;
    if let Some(e) = resp.get("error") { bail!("RPC {method}: {e}"); }
    Ok(resp.get("result").context(format!("no result from {method}"))?.clone())
}

fn parse_hash32(s: &str) -> Result<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s)?.try_into().map_err(|_| anyhow::anyhow!("expected 32 bytes"))
}

fn parse_u64_hex(s: &str) -> Result<u64> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() { return Ok(0); }
    Ok(u64::from_str_radix(s, 16)?)
}

fn to_u32x8(h: &[u8; 32]) -> [u32; 8] {
    let mut r = [0u32; 8];
    for i in 0..8 { r[i] = u32::from_le_bytes([h[i*4], h[i*4+1], h[i*4+2], h[i*4+3]]); }
    r
}

fn words_to_hex(w: &[u32]) -> String {
    let bytes: Vec<u8> = w[..8].iter().flat_map(|w| w.to_le_bytes()).collect();
    hex::encode(bytes)
}
