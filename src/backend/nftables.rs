use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

use super::{Backend, Mode, Plan};

pub const TABLE: &str = "scope";

pub struct Nft;

impl Backend for Nft {
    fn name(&self) -> &'static str {
        "nftables"
    }

    fn apply(&self, plan: &Plan) -> Result<()> {
        // Idempotent: drop any pre-existing scope table first.
        let _ = run_nft(&["delete", "table", "inet", TABLE]);
        let script = build_script(plan);
        feed_nft(&script).context("applying nftables ruleset")?;
        Ok(())
    }

    fn clear(&self) -> Result<()> {
        match run_nft(&["delete", "table", "inet", TABLE]) {
            Ok(_) => {
                eprintln!("scope: removed `inet {TABLE}` table");
                Ok(())
            }
            Err(_) => {
                eprintln!("scope: no `inet {TABLE}` table to remove");
                Ok(())
            }
        }
    }

    fn status(&self) -> Result<()> {
        match run_nft(&["list", "table", "inet", TABLE]) {
            Ok(out) => {
                print!("{out}");
                Ok(())
            }
            Err(_) => {
                println!("scope: no rules installed (`inet {TABLE}` table absent)");
                Ok(())
            }
        }
    }

    fn dry_run(&self, plan: &Plan) -> Result<()> {
        println!("# would apply via: nft -f -");
        print!("{}", build_script(plan));
        Ok(())
    }
}

fn build_script(plan: &Plan) -> String {
    let verdict = if plan.reject { "reject" } else { "drop" };
    let has_v4 = plan.manage_v4 && !plan.set.v4.is_empty();
    let has_v6 = plan.manage_v6 && !plan.set.v6.is_empty();

    let mut s = String::new();
    s.push_str(&format!("table inet {TABLE} {{\n"));

    if has_v4 {
        s.push_str("    set v4_scope {\n");
        s.push_str("        type ipv4_addr\n");
        s.push_str("        flags interval\n");
        s.push_str("        elements = { ");
        let entries: Vec<String> = plan.set.v4.iter().map(|n| n.to_string()).collect();
        s.push_str(&entries.join(", "));
        s.push_str(" }\n");
        s.push_str("    }\n");
    }
    if has_v6 {
        s.push_str("    set v6_scope {\n");
        s.push_str("        type ipv6_addr\n");
        s.push_str("        flags interval\n");
        s.push_str("        elements = { ");
        let entries: Vec<String> = plan.set.v6.iter().map(|n| n.to_string()).collect();
        s.push_str(&entries.join(", "));
        s.push_str(" }\n");
        s.push_str("    }\n");
    }

    s.push_str("    chain output {\n");
    s.push_str("        type filter hook output priority 0; policy accept;\n");

    match plan.mode {
        Mode::Allow => {
            s.push_str("        oifname \"lo\" accept\n");
            if has_v4 {
                s.push_str("        ip daddr @v4_scope accept\n");
            }
            if has_v6 {
                s.push_str("        ip6 daddr @v6_scope accept\n");
            }
            // Terminal reject limited to the families we manage.
            if plan.manage_v4 && plan.manage_v6 {
                s.push_str(&format!("        {verdict}\n"));
            } else if plan.manage_v4 {
                s.push_str(&format!("        meta nfproto ipv4 {verdict}\n"));
            } else if plan.manage_v6 {
                s.push_str(&format!("        meta nfproto ipv6 {verdict}\n"));
            }
        }
        Mode::Deny => {
            if has_v4 {
                s.push_str(&format!("        ip daddr @v4_scope {verdict}\n"));
            }
            if has_v6 {
                s.push_str(&format!("        ip6 daddr @v6_scope {verdict}\n"));
            }
        }
    }

    s.push_str("    }\n");
    s.push_str("}\n");
    s
}

fn run_nft(args: &[&str]) -> Result<String> {
    let out = Command::new("nft")
        .args(args)
        .output()
        .context("spawning nft")?;
    if !out.status.success() {
        bail!(
            "nft {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn feed_nft(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning nft -f -")?;
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(script.as_bytes())
        .context("writing script to nft")?;
    let out = child.wait_with_output().context("waiting on nft")?;
    if !out.status.success() {
        bail!(
            "nft rejected ruleset: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::SpecSet;

    fn plan_with(specs: &[&str], mode: Mode, manage_v4: bool, manage_v6: bool) -> Plan {
        let mut set = SpecSet::default();
        for s in specs {
            set.push(s).unwrap();
        }
        if !manage_v4 {
            set.v4.clear();
        }
        if !manage_v6 {
            set.v6.clear();
        }
        Plan {
            mode,
            set,
            reject: true,
            manage_v4,
            manage_v6,
        }
    }

    #[test]
    fn allow_dual_stack_script() {
        let p = plan_with(&["10.0.0.0/24", "2001:db8::/32"], Mode::Allow, true, true);
        let script = build_script(&p);
        assert!(script.contains("set v4_scope"));
        assert!(script.contains("set v6_scope"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("ip daddr @v4_scope accept"));
        assert!(script.contains("ip6 daddr @v6_scope accept"));
        assert!(script.trim_end().ends_with("    }\n}"));
        assert!(script.contains("        reject\n"));
    }

    #[test]
    fn allow_v4_only_uses_nfproto_reject() {
        let p = plan_with(&["10.0.0.0/24"], Mode::Allow, true, false);
        let script = build_script(&p);
        assert!(script.contains("meta nfproto ipv4 reject"));
        assert!(!script.contains("meta nfproto ipv6"));
    }

    #[test]
    fn deny_omits_loopback_accept() {
        let p = plan_with(&["10.0.0.0/24"], Mode::Deny, true, true);
        let script = build_script(&p);
        assert!(!script.contains("oifname"));
        assert!(script.contains("ip daddr @v4_scope reject"));
    }

    #[test]
    fn drop_verdict_propagates() {
        let mut p = plan_with(&["10.0.0.0/24"], Mode::Allow, true, true);
        p.reject = false;
        let script = build_script(&p);
        assert!(script.contains("        drop\n"));
        assert!(!script.contains("reject"));
    }
}
