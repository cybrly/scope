use anyhow::{Context, Result, bail};
use std::process::Command;

use super::{Backend, Mode, Plan};

pub const CHAIN: &str = "SCOPE";

pub struct IpTables;

impl Backend for IpTables {
    fn name(&self) -> &'static str {
        "iptables"
    }

    fn apply(&self, plan: &Plan) -> Result<()> {
        // Always clear before applying so re-runs are idempotent.
        self.clear()?;

        if plan.manage_v4 {
            install_family(IpFamily::V4, plan).context("installing v4 rules")?;
        }
        if plan.manage_v6 {
            install_family(IpFamily::V6, plan).context("installing v6 rules")?;
        }
        Ok(())
    }

    fn clear(&self) -> Result<()> {
        for fam in [IpFamily::V4, IpFamily::V6] {
            uninstall_family(fam)?;
        }
        Ok(())
    }

    fn status(&self) -> Result<()> {
        for fam in [IpFamily::V4, IpFamily::V6] {
            let bin = fam.bin();
            match run(bin, &["-S", CHAIN]) {
                Ok(out) => {
                    println!("=== {bin} ===");
                    print!("{out}");
                }
                Err(_) => println!("=== {bin} === (no {CHAIN} chain)"),
            }
        }
        Ok(())
    }

    fn dry_run(&self, plan: &Plan) -> Result<()> {
        for fam in [IpFamily::V4, IpFamily::V6] {
            if (fam == IpFamily::V4 && !plan.manage_v4)
                || (fam == IpFamily::V6 && !plan.manage_v6)
            {
                continue;
            }
            println!("# {} commands:", fam.bin());
            for cmd in family_commands(fam, plan) {
                println!("{} {}", fam.bin(), cmd.join(" "));
            }
        }
        Ok(())
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    fn bin(self) -> &'static str {
        match self {
            IpFamily::V4 => "iptables",
            IpFamily::V6 => "ip6tables",
        }
    }
}

fn install_family(fam: IpFamily, plan: &Plan) -> Result<()> {
    for args in family_commands(fam, plan) {
        let owned: Vec<&str> = args.iter().map(String::as_str).collect();
        run(fam.bin(), &owned).with_context(|| format!("{} {}", fam.bin(), args.join(" ")))?;
    }
    Ok(())
}

fn uninstall_family(fam: IpFamily) -> Result<()> {
    // Best-effort: remove every OUTPUT jump to SCOPE, then flush+delete.
    loop {
        match run(fam.bin(), &["-D", "OUTPUT", "-j", CHAIN]) {
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    let _ = run(fam.bin(), &["-F", CHAIN]);
    let _ = run(fam.bin(), &["-X", CHAIN]);
    Ok(())
}

fn family_commands(fam: IpFamily, plan: &Plan) -> Vec<Vec<String>> {
    let entries: Vec<String> = match fam {
        IpFamily::V4 => plan.set.v4.iter().map(|n| n.to_string()).collect(),
        IpFamily::V6 => plan.set.v6.iter().map(|n| n.to_string()).collect(),
    };
    let verdict = if plan.reject {
        match fam {
            IpFamily::V4 => "REJECT",
            IpFamily::V6 => "REJECT",
        }
    } else {
        "DROP"
    };

    let mut cmds: Vec<Vec<String>> = Vec::new();
    cmds.push(vec!["-N".into(), CHAIN.into()]);

    match plan.mode {
        Mode::Allow => {
            cmds.push(vec![
                "-A".into(),
                CHAIN.into(),
                "-o".into(),
                "lo".into(),
                "-j".into(),
                "ACCEPT".into(),
            ]);
            for cidr in &entries {
                cmds.push(vec![
                    "-A".into(),
                    CHAIN.into(),
                    "-d".into(),
                    cidr.clone(),
                    "-j".into(),
                    "ACCEPT".into(),
                ]);
            }
            cmds.push(vec![
                "-A".into(),
                CHAIN.into(),
                "-j".into(),
                verdict.into(),
            ]);
        }
        Mode::Deny => {
            for cidr in &entries {
                cmds.push(vec![
                    "-A".into(),
                    CHAIN.into(),
                    "-d".into(),
                    cidr.clone(),
                    "-j".into(),
                    verdict.into(),
                ]);
            }
        }
    }

    cmds.push(vec![
        "-I".into(),
        "OUTPUT".into(),
        "1".into(),
        "-j".into(),
        CHAIN.into(),
    ]);
    cmds
}

fn run(bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("spawning {bin}"))?;
    if !out.status.success() {
        bail!(
            "{bin} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::SpecSet;

    fn plan(mode: Mode, specs: &[&str]) -> Plan {
        let mut set = SpecSet::default();
        for s in specs {
            set.push(s).unwrap();
        }
        Plan {
            mode,
            set,
            reject: true,
            manage_v4: true,
            manage_v6: true,
        }
    }

    #[test]
    fn allow_chain_structure() {
        let p = plan(Mode::Allow, &["10.0.0.0/24", "192.168.1.5"]);
        let cmds = family_commands(IpFamily::V4, &p);
        // First: -N SCOPE
        assert_eq!(cmds[0], vec!["-N", "SCOPE"]);
        // Loopback ACCEPT before any scope entries
        assert!(cmds[1].iter().any(|a| a == "lo"));
        // Last (before OUTPUT jump): terminal REJECT
        let reject = &cmds[cmds.len() - 2];
        assert_eq!(reject.last().unwrap(), "REJECT");
        // OUTPUT jump installed at position 1
        let last = cmds.last().unwrap();
        assert_eq!(last[0], "-I");
        assert_eq!(last[1], "OUTPUT");
    }

    #[test]
    fn deny_chain_has_no_loopback() {
        let p = plan(Mode::Deny, &["10.0.0.0/24"]);
        let cmds = family_commands(IpFamily::V4, &p);
        assert!(!cmds.iter().any(|c| c.iter().any(|a| a == "lo")));
        // The REJECT rule should target the deny CIDR specifically.
        let reject = cmds.iter().find(|c| c.last().map(|s| s == "REJECT").unwrap_or(false)).unwrap();
        assert!(reject.iter().any(|a| a == "10.0.0.0/24"));
    }
}
