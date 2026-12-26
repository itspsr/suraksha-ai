//! Port-exposure check: classify listening sockets on well-known risky
//! ports (SMB, RDP, Telnet, databases, ...) into Brain signals, with
//! severity scaled by bind address — the same Redis on `127.0.0.1` is a
//! footnote, on `0.0.0.0` it is an incident waiting to happen.

use serde::{Deserialize, Serialize};
use suraksha_core::{AgentId, Signal, TargetKind};

use crate::connections::{ConnProto, Connection};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RiskyPort {
    pub port: u16,
    pub service: &'static str,
    /// Severity when bound to all interfaces (0..=100).
    pub base_severity: f64,
    pub advice: &'static str,
}

const RISKY_PORTS: &[RiskyPort] = &[
    RiskyPort { port: 21, service: "FTP", base_severity: 70.0, advice: "FTP sends passwords in plain text; use SFTP/FTPS or disable it." },
    RiskyPort { port: 23, service: "Telnet", base_severity: 90.0, advice: "Telnet is unencrypted remote access; disable it and use SSH." },
    RiskyPort { port: 135, service: "Windows RPC", base_severity: 70.0, advice: "RPC endpoint mapper should not be reachable from untrusted networks." },
    RiskyPort { port: 139, service: "NetBIOS", base_severity: 75.0, advice: "Legacy NetBIOS file sharing; disable if not needed." },
    RiskyPort { port: 445, service: "SMB file sharing", base_severity: 85.0, advice: "SMB exposed beyond your LAN is a top ransomware entry point; keep it firewalled from the internet/public networks." },
    RiskyPort { port: 1433, service: "Microsoft SQL Server", base_severity: 80.0, advice: "Database port reachable by others; bind to localhost or firewall it." },
    RiskyPort { port: 2375, service: "Docker daemon (unencrypted)", base_severity: 95.0, advice: "Unauthenticated Docker API = full machine takeover; never expose it." },
    RiskyPort { port: 3306, service: "MySQL/MariaDB", base_severity: 80.0, advice: "Database port reachable by others; bind to localhost or firewall it." },
    RiskyPort { port: 3389, service: "Remote Desktop (RDP)", base_severity: 85.0, advice: "RDP is brute-forced constantly; keep it off public networks or behind a VPN." },
    RiskyPort { port: 5432, service: "PostgreSQL", base_severity: 75.0, advice: "Database port reachable by others; bind to localhost or firewall it." },
    RiskyPort { port: 5900, service: "VNC", base_severity: 80.0, advice: "VNC remote control is often weakly authenticated; tunnel it or disable it." },
    RiskyPort { port: 6379, service: "Redis", base_severity: 90.0, advice: "Redis often has no password; bind to localhost and set requirepass." },
    RiskyPort { port: 9200, service: "Elasticsearch", base_severity: 85.0, advice: "Elasticsearch HTTP API exposed; bind to localhost or enable security." },
    RiskyPort { port: 11211, service: "Memcached", base_severity: 85.0, advice: "Memcached has no authentication and is abused for DDoS amplification." },
    RiskyPort { port: 27017, service: "MongoDB", base_severity: 90.0, advice: "MongoDB exposed without auth is mass-scanned and ransomed; bind to localhost and enable auth." },
];

pub fn risky_port_info(port: u16) -> Option<&'static RiskyPort> {
    RISKY_PORTS.iter().find(|r| r.port == port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindScope {
    /// `127.0.0.1` / `::1` — only this machine can connect.
    Loopback,
    /// One specific LAN/public address.
    Specific,
    /// `0.0.0.0` / `::` / `*` — every interface, including public ones.
    Wildcard,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExposureFinding {
    pub connection: Connection,
    pub service: String,
    pub bind_scope: BindScope,
    /// Bind-adjusted severity, 0..=100.
    pub severity: f64,
    pub advice: String,
}

fn bind_scope(conn: &Connection) -> BindScope {
    if conn.local.is_loopback() {
        BindScope::Loopback
    } else if conn.local.is_wildcard() {
        BindScope::Wildcard
    } else {
        BindScope::Specific
    }
}

/// Classify listening sockets. Only known-risky ports produce findings —
/// an unknown listening port is normal (every app has some) and flagging
/// all of them would train users to ignore us. Loopback findings are kept
/// at low severity so the UI can show "present but local-only".
pub fn classify_listening(connections: &[Connection]) -> Vec<ExposureFinding> {
    let mut findings = Vec::new();
    for conn in connections {
        if !conn.is_listening() {
            continue;
        }
        let Some(port) = conn.local.port else { continue };
        let Some(info) = risky_port_info(port) else { continue };
        let scope = bind_scope(conn);
        let severity = match scope {
            BindScope::Wildcard => info.base_severity,
            // Reachable, but only via that one interface.
            BindScope::Specific => (info.base_severity - 15.0).max(20.0),
            BindScope::Loopback => 12.0,
        };
        findings.push(ExposureFinding {
            connection: conn.clone(),
            service: info.service.to_string(),
            bind_scope: scope,
            severity,
            advice: info.advice.to_string(),
        });
    }
    findings.sort_by(|a, b| {
        b.severity
            .partial_cmp(&a.severity)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    findings
}

/// Brain signals for the exposure findings.
pub fn exposure_signals(connections: &[Connection]) -> Vec<Signal> {
    classify_listening(connections)
        .into_iter()
        .map(|f| {
            let conn = &f.connection;
            let who = match (&conn.process, conn.pid) {
                (Some(p), Some(pid)) => format!(" ({p}, pid {pid})"),
                (Some(p), None) => format!(" ({p})"),
                (None, Some(pid)) => format!(" (pid {pid})"),
                (None, None) => String::new(),
            };
            let reach = match f.bind_scope {
                BindScope::Wildcard => "on all network interfaces",
                BindScope::Specific => "on a network interface",
                BindScope::Loopback => "on localhost only",
            };
            Signal {
                agent: AgentId::Firewall,
                kind: "port_exposure".into(),
                severity: f.severity,
                confidence: 0.95,
                evidence: format!(
                    "{} ({}/{}) is listening {}{}. {}",
                    f.service,
                    conn.local,
                    match conn.proto {
                        ConnProto::Tcp => "tcp",
                        ConnProto::Udp => "udp",
                    },
                    reach,
                    who,
                    f.advice
                ),
                target: Some(conn.local.to_string()),
                target_kind: Some(TargetKind::Network),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::{parse_netstat_ano, parse_ss};

    #[test]
    fn wildcard_smb_and_rdp_are_high_severity() {
        let conns = parse_netstat_ano(
            "  TCP    0.0.0.0:445   0.0.0.0:0   LISTENING   4\n\
               TCP    [::]:3389     [::]:0      LISTENING   1100\n",
        );
        let findings = classify_listening(&conns);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].service, "SMB file sharing");
        assert_eq!(findings[0].severity, 85.0);
        assert_eq!(findings[0].bind_scope, BindScope::Wildcard);
        assert_eq!(findings[1].severity, 85.0);
    }

    #[test]
    fn loopback_database_is_low_severity() {
        let conns = parse_ss(
            "tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:((\"redis-server\",pid=777,fd=6))\n",
        );
        let findings = classify_listening(&conns);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].bind_scope, BindScope::Loopback);
        assert!(findings[0].severity < 20.0);
        // Brain stays Safe on localhost-only Redis.
        let assessment = suraksha_core::evaluate_risk(exposure_signals(&conns));
        assert_eq!(assessment.verdict, suraksha_core::Verdict::Safe);
    }

    #[test]
    fn specific_bind_is_between_loopback_and_wildcard() {
        let conns = parse_ss("tcp LISTEN 0 4096 192.168.1.5:3306 0.0.0.0:*\n");
        let f = &classify_listening(&conns)[0];
        assert_eq!(f.bind_scope, BindScope::Specific);
        assert_eq!(f.severity, 65.0); // 80 - 15
    }

    #[test]
    fn non_listening_and_unknown_ports_are_ignored() {
        let conns = parse_ss(
            "tcp ESTAB 0 0 192.168.1.5:52341 93.184.216.34:445 users:((\"x\",pid=1,fd=1))\n\
             tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\n\
             tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n",
        );
        assert!(classify_listening(&conns).is_empty());
    }

    #[test]
    fn signals_carry_evidence_and_target() {
        let conns = parse_netstat_ano("  TCP    0.0.0.0:23  0.0.0.0:0  LISTENING  900\n");
        let signals = exposure_signals(&conns);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].kind, "port_exposure");
        assert!(signals[0].evidence.contains("Telnet"));
        assert!(signals[0].evidence.contains("all network interfaces"));
        assert_eq!(signals[0].target.as_deref(), Some("0.0.0.0:23"));
        let assessment = suraksha_core::evaluate_risk(signals);
        assert_eq!(assessment.verdict, suraksha_core::Verdict::Dangerous);
    }

    #[test]
    fn known_risky_ports_table() {
        for port in [21, 23, 445, 3389, 3306, 5432, 6379, 27017] {
            assert!(risky_port_info(port).is_some(), "port {port}");
        }
        assert!(risky_port_info(443).is_none());
        assert!(risky_port_info(22).is_none());
    }
}
