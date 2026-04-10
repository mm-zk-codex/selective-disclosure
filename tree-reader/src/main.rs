use anyhow::{Context, Result};
use clap::Parser;
use std::path::PathBuf;

use zksync_os_merkle_tree::MerkleTree;
use zksync_os_merkle_tree::storage::RocksDBWrapper;

#[derive(Parser)]
#[command(name = "tree-reader", about = "Read merkle tree root hash and leaf count")]
struct Cli {
    /// Path to the tree RocksDB directory
    #[arg(long)]
    tree_db: PathBuf,

    /// Tree version (typically equals batch number for 1-block-per-batch chains)
    #[arg(long)]
    version: Option<u64>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    println!("Opening tree DB at: {}", cli.tree_db.display());
    let db = RocksDBWrapper::new(&cli.tree_db).context("failed to open tree DB")?;
    let tree = MerkleTree::new(db).context("failed to create MerkleTree")?;

    let latest = tree.latest_version().context("failed to get latest version")?;
    println!("Latest version: {:?}", latest);

    let version = cli.version.unwrap_or_else(|| latest.unwrap_or(0));

    let info = tree.root_info(version).context("failed to get root info")?;
    match info {
        Some((root_hash, leaf_count)) => {
            println!("\nVersion {} tree state:", version);
            println!("  merkle_root: 0x{}", hex::encode(root_hash));
            println!("  leaf_count: {}", leaf_count);
        }
        None => {
            println!("Version {} not found", version);
            // Try nearby versions
            for v in (version.saturating_sub(5))..=(version + 5) {
                if let Ok(Some((rh, lc))) = tree.root_info(v) {
                    println!("  version {} exists: root=0x{}, leaves={}", v, hex::encode(rh), lc);
                }
            }
        }
    }

    Ok(())
}
