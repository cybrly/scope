# scope

Enforce engagement scope at the network layer.

`scope` is a small Rust CLI that installs firewall rules so that the machine you're
running on either **only** reaches a defined scope, or specifically **cannot** reach
a set of out-of-scope hosts. It's aimed at pentesters who've been given a scope
document and want the operating system itself to enforce it — not a wrapper script,
not vigilance.

It drives **nftables** by default and falls back to **iptables**.

## Install

```sh
cargo install scope
```

Or from source:

```sh
git clone <repo>/scope && cd scope && cargo install --path .
```

Requires Linux with `nft` (recommended) or `iptables`/`ip6tables` on `PATH` (or
in `/sbin`, `/usr/sbin`). `scope` must run as root to modify the firewall.

## Usage

```text
scope allow  <CIDR|IP|@file> ... [--file PATH] [--foreground] [--drop] [--dry-run]
scope deny   <CIDR|IP|@file> ... [--file PATH] [--foreground] [--drop] [--dry-run]
scope clear
scope status
```

`SPEC` is a CIDR (`10.0.0.0/24`, `2001:db8::/32`), a bare IP (treated as `/32` or
`/128`), or a file reference like `@scope.txt`. List files support `#` comments
and blank lines.

### Allow-list (lock yourself into scope)

Only the listed networks are reachable; everything else outbound is rejected.
Loopback is always permitted.

```sh
sudo scope allow 10.10.0.0/16 192.168.50.0/24
sudo scope allow @engagement-scope.txt
sudo scope allow @scope.txt --foreground   # auto-clears on Ctrl-C
```

### Deny-list (block specific out-of-scope hosts)

Only the listed networks are blocked; everything else stays reachable.

```sh
sudo scope deny 10.0.0.5 10.0.0.7 10.0.0.9
sudo scope deny @exclusions.txt
```

### Inspect / clean up

```sh
sudo scope status   # show installed rules
sudo scope clear    # remove every rule scope installed
```

`scope clear` is idempotent and safe to run when nothing is installed.

### Useful flags

| Flag           | Meaning |
|----------------|---------|
| `--foreground` | Hold rules for the lifetime of this process; tear them down on `SIGINT`/`SIGTERM`. |
| `--drop`       | Use `DROP` instead of `REJECT`. Slower for the operator (no ICMP unreachable) but quieter. |
| `--ipv4-only`  | Manage only IPv4. IPv6 is untouched. |
| `--ipv6-only`  | Manage only IPv6. IPv4 is untouched. |
| `--backend`    | Force `nft` or `iptables` instead of auto-detecting. |
| `--dry-run`    | Print the ruleset that would be applied and exit. |

## Mechanics

- **nftables backend**: creates a dedicated `inet scope` table with an `output`
  chain hooked at priority 0. Scope entries are stored as interval sets
  (`v4_scope`, `v6_scope`) so prefix matching is efficient. `scope clear` simply
  deletes the table.
- **iptables backend**: creates a `SCOPE` chain in `filter`, populates it with
  per-CIDR rules, and inserts a jump at the top of `OUTPUT`. `ip6tables` gets
  the equivalent chain for IPv6.
- **Allow mode** always permits loopback (`oifname lo` / `-o lo`). Anything not
  explicitly accepted is rejected (or dropped, with `--drop`).
- **Deny mode** is strict: only listed entries are blocked, with no implicit
  loopback exception — what you list is exactly what you block.

## Caveats

- DNS: in **allow** mode, your DNS resolver must be inside the scope, or the
  resolver's IP must be added to the list. `scope` does not auto-allow DNS.
- The default install persists rules **until reboot** or `scope clear`. Use
  `--foreground` for engagements where you want the rules tied to a terminal
  session.
- This only constrains the host you run it on. If your machine routes through
  a tunnel/VPN, scope still applies — but if you spawn containers with their
  own network namespaces, you'll need to apply `scope` inside each namespace.
- macOS (`pf`) and Windows are not yet supported. PRs welcome.

## License

MIT OR Apache-2.0 — pick whichever fits your project.
