use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

#[derive(Default, Debug, Clone)]
pub struct SpecSet {
    pub v4: Vec<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
}

impl SpecSet {
    pub fn push(&mut self, raw: &str) -> Result<()> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            match net {
                IpNet::V4(n) => self.v4.push(n),
                IpNet::V6(n) => self.v6.push(n),
            }
            return Ok(());
        }
        if let Ok(addr) = trimmed.parse::<IpAddr>() {
            match addr {
                IpAddr::V4(a) => self.v4.push(Ipv4Net::new(a, 32).unwrap()),
                IpAddr::V6(a) => self.v6.push(Ipv6Net::new(a, 128).unwrap()),
            }
            return Ok(());
        }
        bail!("not a valid IP or CIDR: {trimmed}");
    }

    pub fn load_file(&mut self, path: &Path) -> Result<()> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        for (lineno, line) in text.lines().enumerate() {
            let payload = line.split('#').next().unwrap().trim();
            if payload.is_empty() {
                continue;
            }
            self.push(payload)
                .with_context(|| format!("{}:{}", path.display(), lineno + 1))?;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cidr_and_bare_ip() {
        let mut s = SpecSet::default();
        s.push("10.0.0.0/24").unwrap();
        s.push("192.168.1.5").unwrap();
        s.push("2001:db8::/32").unwrap();
        s.push("::1").unwrap();
        assert_eq!(s.v4.len(), 2);
        assert_eq!(s.v6.len(), 2);
        assert_eq!(s.v4[1].prefix_len(), 32);
        assert_eq!(s.v6[1].prefix_len(), 128);
    }

    #[test]
    fn rejects_garbage() {
        let mut s = SpecSet::default();
        assert!(s.push("not-an-ip").is_err());
    }

    #[test]
    fn loads_file_with_comments() {
        let dir = std::env::temp_dir();
        let path = dir.join("scope-test-list.txt");
        std::fs::write(
            &path,
            "# a comment\n10.0.0.0/8\n\n  192.168.0.0/16  # inline\n2001:db8::/32\n",
        )
        .unwrap();
        let mut s = SpecSet::default();
        s.load_file(&path).unwrap();
        assert_eq!(s.v4.len(), 2);
        assert_eq!(s.v6.len(), 1);
        let _ = std::fs::remove_file(&path);
    }
}
