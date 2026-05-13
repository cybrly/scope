use anyhow::{Context, Result};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::backend::{Backend, Plan};

pub fn run_foreground(backend: &dyn Backend, plan: &Plan) -> Result<()> {
    backend.apply(plan).context("installing rules")?;
    eprintln!(
        "scope: rules active via {}. Press Ctrl-C (or send SIGTERM) to tear down.",
        backend.name()
    );

    let mut signals =
        Signals::new([SIGINT, SIGTERM]).context("registering signal handlers")?;
    if let Some(sig) = signals.forever().next() {
        eprintln!("scope: received signal {sig}, clearing rules...");
    }
    backend.clear().context("clearing rules on shutdown")?;
    eprintln!("scope: rules cleared.");
    Ok(())
}
