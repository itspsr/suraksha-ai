//! Live connection monitor: pure parsers for Windows `netstat -ano` and
//! Linux `ss -tunap` / `ss -tuna` output, plus a per-OS runner.
//!
//! Honest limits: without elevation, `ss -p` only shows processes you own
//! and `netstat -ano` shows PIDs but not process names (mapping PID -> exe
//! is the realtime agent's job). UDP has no real "state"; netstat omits it
//! and `ss` reports `UNCONN`.

use serde::{Deserialize, Serialize};

use crate::{run_capture, Result};
#[cfg(not(any(windows, target_os = "linux")))]
use crate::FirewallError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnProto {
    Tcp,
    Udp,
}

impl std::fmt::Display for ConnProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ConnProto::Tcp => "tcp",
            ConnProto::Udp => "udp",
        })
    }
}

/// One end of a connection. `address` is kept as text because tools print
/// wildcards (`*`, `0.0.0.0`, `[::]`) and interface suffixes
/// (`127.0.0.53%lo`) that are not plain IPs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub address: String,
    pub port: Option<u16>,
}

impl Endpoint {
    /// Parse `192.168.1.5:443`, `[::1]:443`, `0.0.0.0:*`, `*:*`,
    /// `127.0.0.53%lo:53`.
    pub fn parse(text: &str) -> Endpoint {
        let text = text.trim();
        if let Some(rest) = text.strip_prefix('[') {
            if let Some((addr, port)) = rest.split_once("]:") {
                return Endpoint {
                    address: addr.to_string(),
                    port: port.parse().ok(),
                };
            }
        }
        match text.rsplit_once(':') {
            Some((addr, port)) => Endpoint {
                address: addr.to_string(),
                port: port.parse().ok(),
            },
            None => Endpoint {
                address: text.to_string(),
                port: None,
            },
        }
    }

    pub fn is_loopback(&self) -> bool {
        let addr = self.address.split('%').next().unwrap_or("");
        addr == "::1"
            || addr.starts_with("127.")
            || addr.eq_ignore_ascii_case("localhost")
    }

    /// Bound to every interface (`0.0.0.0`, `::`, `*`).
    pub fn is_wildcard(&self) -> bool {
        let addr = self.address.split('%').next().unwrap_or("");
        matches!(addr, "0.0.0.0" | "::" | "*" | "")
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(p) if self.address.contains(':') => write!(f, "[{}]:{}", self.address, p),
            Some(p) => write!(f, "{}:{}", self.address, p),
            None => write!(f, "{}:*", self.address),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub proto: ConnProto,
    pub local: Endpoint,
    pub remote: Endpoint,
    /// Normalized uppercase state (`ESTABLISHED`, `LISTEN`/`LISTENING`,
    /// `TIME_WAIT`, `UNCONN`, ...); `None` for netstat UDP rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
}

impl Connection {
    pub fn is_listening(&self) -> bool {
        match self.state.as_deref() {
            Some("LISTEN") | Some("LISTENING") => true,
            // UDP sockets waiting for datagrams: ss says UNCONN with a
            // wildcard peer; netstat UDP rows have no state and `*:*` peer.
            Some("UNCONN") => self.proto == ConnProto::Udp && self.remote.is_wildcard(),
            None => self.proto == ConnProto::Udp && self.remote.is_wildcard(),
            _ => false,
        }
    }
}

/// Parse Windows `netstat -ano` output. Header/blank lines are skipped;
/// malformed rows are ignored rather than failing the whole snapshot.
pub fn parse_netstat_ano(text: &str) -> Vec<Connection> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let proto = match f[0].to_ascii_uppercase().as_str() {
            "TCP" => ConnProto::Tcp,
            "UDP" => ConnProto::Udp,
            _ => continue,
        };
        // TCP: proto local remote STATE pid | UDP: proto local remote pid
        let (state, pid) = if f.len() >= 5 {
            (Some(f[3].to_ascii_uppercase()), f[4].parse().ok())
        } else {
            (None, f[3].parse().ok())
        };
        out.push(Connection {
            proto,
            local: Endpoint::parse(f[1]),
            remote: Endpoint::parse(f[2]),
            state,
            pid,
            process: None,
        });
    }
    out
}

/// Parse Linux `ss -tunap` / `ss -tuna` output. Also accepts the older
/// `ss -tuna` layout without a Netid column (protocol then defaults to TCP
/// for stateful rows — callers wanting exact UDP should use `-tunap` form,
/// which is what our runner requests).
pub fn parse_ss(text: &str) -> Vec<Connection> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 || f[0] == "Netid" || f[0] == "State" {
            continue;
        }
        let (proto, rest): (ConnProto, &[&str]) = match f[0].to_ascii_lowercase().as_str() {
            "tcp" | "tcp6" => (ConnProto::Tcp, &f[1..]),
            "udp" | "udp6" => (ConnProto::Udp, &f[1..]),
            _ => (ConnProto::Tcp, &f[..]),
        };
        // rest: State Recv-Q Send-Q Local Peer [Process...]
        if rest.len() < 5 {
            continue;
        }
        let state = rest[0].to_ascii_uppercase();
        let local = Endpoint::parse(rest[3]);
        let remote = Endpoint::parse(rest[4]);
        let (process, pid) = if rest.len() >= 6 {
            parse_ss_process(&rest[5..].join(" "))
        } else {
            (None, None)
        };
        out.push(Connection {
            proto,
            local,
            remote,
            state: Some(state),
            pid,
            process,
        });
    }
    out
}

/// `users:(("sshd",pid=1234,fd=3))` -> (`sshd`, 1234). First process wins
/// when several share the socket.
fn parse_ss_process(text: &str) -> (Option<String>, Option<u32>) {
    let process = text
        .split('"')
        .nth(1)
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty());
    let pid = text.split("pid=").nth(1).and_then(|rest| {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    });
    (process, pid)
}

/// Snapshot current connections with the OS tool. Windows: `netstat -ano`.
/// Linux: `ss -tunap`, falling back to `ss -tuna` if `-p` is refused.
pub fn list_connections() -> Result<Vec<Connection>> {
    #[cfg(windows)]
    {
        let text = run_capture("netstat", &["-ano"])?;
        Ok(parse_netstat_ano(&text))
    }
    #[cfg(target_os = "linux")]
    {
        match run_capture("ss", &["-tunap"]) {
            Ok(text) => Ok(parse_ss(&text)),
            Err(_) => {
                let text = run_capture("ss", &["-tuna"])?;
                Ok(parse_ss(&text))
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(FirewallError::Unsupported {
            action: "list live connections".into(),
            command: "netstat -ano (Windows) / ss -tunap (Linux)".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Realistic `netstat -ano` (Windows 11).
    const NETSTAT: &str = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    192.168.1.5:52341      93.184.216.34:443      ESTABLISHED     1234
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    [::]:3389              [::]:0                 LISTENING       1100
  TCP    127.0.0.1:27017        0.0.0.0:0              LISTENING       5678
  TCP    192.168.1.5:52342      203.0.113.10:443       TIME_WAIT       0
  UDP    0.0.0.0:5353           *:*                                    2222
  UDP    [::]:5353              *:*                                    2222
";

    #[test]
    fn netstat_parses_all_rows() {
        let conns = parse_netstat_ano(NETSTAT);
        assert_eq!(conns.len(), 7);
        let est = &conns[0];
        assert_eq!(est.proto, ConnProto::Tcp);
        assert_eq!(est.local.port, Some(52341));
        assert_eq!(est.remote.address, "93.184.216.34");
        assert_eq!(est.state.as_deref(), Some("ESTABLISHED"));
        assert_eq!(est.pid, Some(1234));
        assert!(!est.is_listening());

        let smb = &conns[1];
        assert!(smb.is_listening());
        assert!(smb.local.is_wildcard());

        let rdp6 = &conns[2];
        assert_eq!(rdp6.local.address, "::");
        assert_eq!(rdp6.local.port, Some(3389));
        assert!(rdp6.local.is_wildcard());

        let mongo = &conns[3];
        assert!(mongo.local.is_loopback());

        let udp = &conns[5];
        assert_eq!(udp.proto, ConnProto::Udp);
        assert_eq!(udp.state, None);
        assert_eq!(udp.remote.port, None);
        assert!(udp.is_listening());
        assert_eq!(udp.pid, Some(2222));
    }

    // Realistic `ss -tunap` (Ubuntu).
    const SS: &str = "\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=1234,fd=3))
tcp   LISTEN 0      4096   [::]:22             [::]:*            users:((\"sshd\",pid=1234,fd=4))
tcp   ESTAB  0      0      192.168.1.5:52341   93.184.216.34:443 users:((\"firefox\",pid=4321,fd=88))
udp   UNCONN 0      0      127.0.0.53%lo:53    0.0.0.0:*         users:((\"systemd-resolve\",pid=999,fd=13))
tcp   LISTEN 0      511    127.0.0.1:6379      0.0.0.0:*
tcp   TIME-WAIT 0   0      192.168.1.5:40000   203.0.113.10:443
";

    #[test]
    fn ss_parses_all_rows() {
        let conns = parse_ss(SS);
        assert_eq!(conns.len(), 6);
        assert_eq!(conns[0].process.as_deref(), Some("sshd"));
        assert_eq!(conns[0].pid, Some(1234));
        assert!(conns[0].is_listening());
        assert_eq!(conns[1].local.address, "::");
        assert_eq!(conns[2].state.as_deref(), Some("ESTAB"));
        assert_eq!(conns[3].proto, ConnProto::Udp);
        assert!(conns[3].local.is_loopback());
        assert!(conns[3].is_listening());
        // No process column (not our process / no permission): still parsed.
        assert_eq!(conns[4].local.port, Some(6379));
        assert_eq!(conns[4].pid, None);
        assert_eq!(conns[5].state.as_deref(), Some("TIME-WAIT"));
    }

    #[test]
    fn ss_without_netid_column() {
        let text = "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n\
                    LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\n";
        let conns = parse_ss(text);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].local.port, Some(8080));
        assert!(conns[0].is_listening());
    }

    #[test]
    fn endpoint_parsing_and_display() {
        assert_eq!(Endpoint::parse("[::1]:443").address, "::1");
        assert!(Endpoint::parse("[::1]:443").is_loopback());
        assert_eq!(Endpoint::parse("*:*").port, None);
        assert!(Endpoint::parse("*:*").is_wildcard());
        assert_eq!(Endpoint::parse("10.0.0.2:22").to_string(), "10.0.0.2:22");
        assert_eq!(Endpoint::parse("[::]:22").to_string(), "[::]:22");
        assert!(!Endpoint::parse("192.168.1.5:22").is_wildcard());
        assert!(!Endpoint::parse("192.168.1.5:22").is_loopback());
    }

    #[test]
    fn garbage_input_yields_no_connections() {
        assert!(parse_netstat_ano("hello world\n").is_empty());
        assert!(parse_ss("").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_list_connections_on_linux() {
        // ss may be absent in minimal containers; if it runs, rows must parse.
        if let Ok(conns) = list_connections() {
            for c in &conns {
                assert!(c.local.port.is_some() || c.proto == ConnProto::Udp);
            }
        }
    }
}
