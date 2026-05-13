use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

use crate::backend::{self, Mode, Plan};
use crate::scope::SpecSet;

#[derive(Parser, Debug)]
#[command(
    name = "scope",
    version,
    about = "Enforce engagement scope at the network layer.",
    long_about = "Install firewall rules so that the operator's machine can either ONLY reach \
                  a defined scope (allow) or specifically NOT reach a set of out-of-scope hosts (deny). \
                  Backed by nftables or iptables; auto-detected by default."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Allow only the listed hosts/CIDRs outbound; block everything else.
    Allow(ApplyArgs),
    /// Deny the listed hosts/CIDRs outbound; everything else stays reachable.
    Deny(ApplyArgs),
    /// Remove all rules previously installed by `scope`.
    Clear(SimpleArgs),
    /// Print the rules currently installed by `scope`.
    Status(SimpleArgs),
}

#[derive(Args, Debug)]
pub struct ApplyArgs {
    /// CIDRs or IPs. Bare IPs are treated as /32 (v4) or /128 (v6).
    /// Prefix with `@` to load a list from a file, e.g. `@scope.txt`.
    #[arg(value_name = "SPEC")]
    pub specs: Vec<String>,

    /// Read entries from a file (one per line; `#` comments and blank lines ignored).
    /// May be passed multiple times.
    #[arg(short, long, value_name = "PATH")]
    pub file: Vec<PathBuf>,

    /// Hold rules for the lifetime of this process; tear down on Ctrl-C / SIGTERM.
    /// Without this flag, rules persist until `scope clear` (or reboot).
    #[arg(long)]
    pub foreground: bool,

    /// Firewall backend (default: auto-detect, prefers nftables).
    #[arg(long, value_enum)]
    pub backend: Option<BackendChoice>,

    /// Only manage IPv4 traffic. Leaves IPv6 untouched.
    #[arg(long, conflicts_with = "ipv6_only")]
    pub ipv4_only: bool,

    /// Only manage IPv6 traffic. Leaves IPv4 untouched.
    #[arg(long)]
    pub ipv6_only: bool,

    /// Use DROP instead of REJECT. Slower for the operator (timeouts instead of
    /// ICMP unreachable) but quieter on the wire.
    #[arg(long)]
    pub drop: bool,

    /// Print the rules that would be applied, then exit without touching the firewall.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Args, Debug)]
pub struct SimpleArgs {
    /// Firewall backend (default: auto-detect, prefers nftables).
    #[arg(long, value_enum)]
    pub backend: Option<BackendChoice>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum BackendChoice {
    Nft,
    Iptables,
}

pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Allow(args) => apply(args, Mode::Allow),
        Command::Deny(args) => apply(args, Mode::Deny),
        Command::Clear(args) => {
            require_root()?;
            backend::select(args.backend)?.clear()
        }
        Command::Status(args) => backend::select(args.backend)?.status(),
    }
}

fn apply(args: ApplyArgs, mode: Mode) -> Result<()> {
    if args.specs.is_empty() && args.file.is_empty() {
        bail!("no scope specified — pass CIDRs/IPs as arguments or use --file PATH");
    }

    let mut set = SpecSet::default();
    for raw in &args.specs {
        if let Some(path) = raw.strip_prefix('@') {
            set.load_file(path.as_ref())
                .with_context(|| format!("loading {path}"))?;
        } else {
            set.push(raw).with_context(|| format!("parsing {raw:?}"))?;
        }
    }
    for path in &args.file {
        set.load_file(path)
            .with_context(|| format!("loading {}", path.display()))?;
    }

    let manage_v4 = !args.ipv6_only;
    let manage_v6 = !args.ipv4_only;
    if !manage_v4 {
        set.v4.clear();
    }
    if !manage_v6 {
        set.v6.clear();
    }

    if set.is_empty() {
        bail!("no usable entries after filtering — nothing to apply");
    }

    let plan = Plan {
        mode,
        set,
        reject: !args.drop,
        manage_v4,
        manage_v6,
    };

    let backend = backend::select(args.backend)?;

    if args.dry_run {
        backend.dry_run(&plan)?;
        return Ok(());
    }

    require_root()?;

    if args.foreground {
        crate::lifecycle::run_foreground(backend.as_ref(), &plan)
    } else {
        backend.apply(&plan)?;
        eprintln!(
            "scope: {} rules installed via {} ({} v4 / {} v6). Run `scope clear` to remove.",
            match mode {
                Mode::Allow => "allow",
                Mode::Deny => "deny",
            },
            backend.name(),
            plan.set.v4.len(),
            plan.set.v6.len(),
        );
        Ok(())
    }
}

fn require_root() -> Result<()> {
    // SAFETY: geteuid is always safe to call.
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        bail!("scope must be run as root (current euid={uid}); try `sudo scope ...`");
    }
    Ok(())
}
