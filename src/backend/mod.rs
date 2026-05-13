use anyhow::{Result, bail};
use std::process::Command;

use crate::cli::BackendChoice;
use crate::scope::SpecSet;

pub mod iptables;
pub mod nftables;

#[derive(Copy, Clone, Debug)]
pub enum Mode {
    Allow,
    Deny,
}

#[derive(Debug)]
pub struct Plan {
    pub mode: Mode,
    pub set: SpecSet,
    pub reject: bool,
    pub manage_v4: bool,
    pub manage_v6: bool,
}

pub trait Backend {
    fn name(&self) -> &'static str;
    fn apply(&self, plan: &Plan) -> Result<()>;
    fn clear(&self) -> Result<()>;
    fn status(&self) -> Result<()>;
    fn dry_run(&self, plan: &Plan) -> Result<()>;
}

pub fn select(choice: Option<BackendChoice>) -> Result<Box<dyn Backend>> {
    match choice {
        Some(BackendChoice::Nft) => {
            if !has_binary("nft") {
                bail!("nftables backend requested but `nft` was not found on PATH");
            }
            Ok(Box::new(nftables::Nft))
        }
        Some(BackendChoice::Iptables) => {
            if !has_binary("iptables") {
                bail!("iptables backend requested but `iptables` was not found on PATH");
            }
            Ok(Box::new(iptables::IpTables))
        }
        None => {
            if has_binary("nft") {
                Ok(Box::new(nftables::Nft))
            } else if has_binary("iptables") {
                Ok(Box::new(iptables::IpTables))
            } else {
                bail!("neither `nft` nor `iptables` was found on PATH — install one or pass --backend explicitly");
            }
        }
    }
}

fn has_binary(name: &str) -> bool {
    // Try a few common sbin paths in addition to PATH, because `nft`/`iptables`
    // often live in /sbin or /usr/sbin which aren't always on a user's PATH.
    for prefix in ["", "/sbin/", "/usr/sbin/"] {
        let candidate = format!("{prefix}{name}");
        if Command::new(&candidate)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}
