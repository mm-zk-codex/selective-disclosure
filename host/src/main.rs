use airbender_host::{Inputs, Program, Prover, Runner, Verifier, VerificationRequest};
use alloy_primitives::keccak256;
use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;

mod fetch;

#[derive(Parser)]
#[command(name = "selective-disclosure", about = "Prove transaction inclusion in a zkSync OS batch")]
struct Cli {
    /// Transaction hash to prove (0x-prefixed)
    #[arg(long)]
    tx_hash: String,

    /// Merkle tree root hash (0x-prefixed, from sequencer)
    #[arg(long)]
    merkle_root: String,

    /// Merkle tree leaf count (from sequencer)
    #[arg(long)]
    leaf_count: u64,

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
    let merkle_root = parse_hash32(&cli.merkle_root)?;

    println!("=== Selective Disclosure Proof Generator ===\n");
    println!("Target tx: 0x{}", hex::encode(tx_hash));

    // 1. Fetch witness data
    println!("\n[1/4] Fetching witness data...");
    let w = fetch::fetch_witness(
        &cli.l1_rpc, &cli.l2_rpc, &cli.diamond_proxy,
        &tx_hash, merkle_root, cli.leaf_count,
    ).await.context("fetch witness")?;

    println!("  Batch: {}, Block: {}, Txs in block: {}", w.batch_number, w.block_number, w.tx_hashes.len());
    println!("  storedBatchHash: 0x{}", hex::encode(w.stored_batch_hash));

    // 2. Build circuit inputs
    println!("\n[2/4] Preparing circuit inputs...");
    let mut inputs = Inputs::new();

    // Public inputs
    inputs.push(&w.stored_batch_hash)?;
    inputs.push(&tx_hash)?;

    // StoredBatchInfo
    inputs.push(&w.batch_number)?;
    inputs.push(&w.state_commitment)?;
    inputs.push(&w.number_of_layer1_txs)?;
    inputs.push(&w.priority_operations_hash)?;
    inputs.push(&w.dependency_roots_rolling_hash)?;
    inputs.push(&w.l2_to_l1_logs_root_hash)?;
    inputs.push(&w.commitment)?;

    // State commitment preimage
    inputs.push(&w.merkle_root)?;
    inputs.push(&w.leaf_count)?;
    inputs.push(&w.last_block_number)?;
    inputs.push(&w.block_hashes_blake)?;
    inputs.push(&w.last_block_timestamp)?;

    // Block hashes
    inputs.push(&256u32)?;
    inputs.push(&w.target_block_index)?;
    for bh in &w.block_hashes_256 { inputs.push(bh)?; }

    // Block header
    inputs.push(&w.header_parent_hash)?;
    inputs.push(&w.header_beneficiary)?;
    inputs.push(&w.header_transactions_root)?;
    inputs.push(&w.header_number)?;
    inputs.push(&w.header_gas_limit)?;
    inputs.push(&w.header_gas_used)?;
    inputs.push(&w.header_timestamp)?;
    inputs.push(&w.header_mix_hash)?;
    inputs.push(&w.header_base_fee)?;

    // Tx hashes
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

    // Verify output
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

    // 4. Generate CPU proof
    println!("\n[4/4] Generating CPU proof...");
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

fn parse_hash32(s: &str) -> Result<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s)?.try_into().map_err(|_| anyhow::anyhow!("expected 32 bytes"))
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
