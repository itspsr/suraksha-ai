//! Malicious IP/domain blocklist: matcher (exact IP, IPv4 CIDR, domain
//! suffix), abuse.ch Feodo Tracker feed parser, TTL cache that stays usable
//! offline (stale beats nothing), and Brain signal production.
//!
//! Default feed: Feodo Tracker IP blocklist (botnet C2 servers tracked by
//! abuse.ch) — free, no API key: <https://feodotracker.abuse.ch/downloads/ipblocklist.json>
//! Fetching shells out to system `curl` (see crate docs for why); parsing
//! and matching are pure.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;

use suraksha_core::{AgentId, Signal, TargetKind};

use crate::{now_unix, run_capture, FirewallError, Result};

pub const DEFAULT_FEED_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";
/// Feodo updates continuously; 6h is fresh enough for C2 IPs without
/// hammering a free community feed.
pub const DEFAULT_TTL_SECS: u64 = 6 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    Ip,
    Cidr,
    Domain,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockEntry {
    /// IP, `a.b.c.d/n`, or domain, as listed.
    pub value: String,
    pub kind: EntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// e.g. the malware family from Feodo ("Emotet", "QakBot", ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
}

impl BlockEntry {
    pub fn ip(ip: Ipv4Addr) -> Self {
        BlockEntry {
            value: ip.to_string(),
            kind: EntryKind::Ip,
            source: None,
            malware: None,
            first_seen: None,
        }
    }
}

/// IPv4 CIDR block, e.g. `203.0.113.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrV4 {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl CidrV4 {
    pub fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = text.trim().split_once('/')?;
        let network = Ipv4Addr::from_str(addr.trim()).ok()?;
        let prefix: u8 = prefix.trim().parse().ok()?;
        if prefix > 32 {
            return None;
        }
        Some(CidrV4 { network, prefix })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix == 0 {
            return true;
        }
        let mask: u32 = u32::MAX << (32 - self.prefix as u32);
        (u32::from(self.network) & mask) == (u32::from(ip) & mask)
    }
}

impl std::fmt::Display for CidrV4 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Lowercase, strip scheme/path/port/trailing dot. Returns `None` for
/// empty or obviously-not-a-domain input.
pub fn normalize_domain(input: &str) -> Option<String> {
    let mut s = input.trim().to_ascii_lowercase();
    if let Some(rest) = s.split("://").nth(1) {
        s = rest.to_string();
    }
    s = s.split(['/', '?', '#']).next().unwrap_or("").to_string();
    if let Some((host, _port)) = s.rsplit_once(':') {
        // Only strip a numeric port (leave IPv6-ish input alone; it will
        // fail the label checks below anyway).
        if _port.chars().all(|c| c.is_ascii_digit()) && !_port.is_empty() {
            s = host.to_string();
        }
    }
    let s = s.trim_end_matches('.').trim_start_matches("*.").to_string();
    if s.is_empty()
        || !s.contains('.')
        || s.starts_with('.')
        || s.contains("..")
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    Some(s)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub entry: BlockEntry,
    /// How it matched: "exact IP", "CIDR 203.0.113.0/24", "domain suffix".
    pub matched_by: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Blocklist {
    pub entries: Vec<BlockEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
}

impl Blocklist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Add one raw line/entry value, auto-detecting IP vs CIDR vs domain.
    /// Returns false if the value is none of those.
    pub fn add_raw(&mut self, raw: &str, source: Option<&str>) -> bool {
        let value = raw.trim();
        if let Ok(ip) = Ipv4Addr::from_str(value) {
            self.entries.push(BlockEntry {
                source: source.map(|s| s.to_string()),
                ..BlockEntry::ip(ip)
            });
            true
        } else if let Some(cidr) = CidrV4::parse(value) {
            self.entries.push(BlockEntry {
                value: cidr.to_string(),
                kind: EntryKind::Cidr,
                source: source.map(|s| s.to_string()),
                malware: None,
                first_seen: None,
            });
            true
        } else if let Some(domain) = normalize_domain(value) {
            self.entries.push(BlockEntry {
                value: domain,
                kind: EntryKind::Domain,
                source: source.map(|s| s.to_string()),
                malware: None,
                first_seen: None,
            });
            true
        } else {
            false
        }
    }

    pub fn match_ip(&self, ip: Ipv4Addr) -> Option<Match> {
        for entry in &self.entries {
            match entry.kind {
                EntryKind::Ip => {
                    if Ipv4Addr::from_str(&entry.value).ok() == Some(ip) {
                        return Some(Match {
                            entry: entry.clone(),
                            matched_by: "exact IP".into(),
                        });
                    }
                }
                EntryKind::Cidr => {
                    if let Some(cidr) = CidrV4::parse(&entry.value) {
                        if cidr.contains(ip) {
                            return Some(Match {
                                entry: entry.clone(),
                                matched_by: format!("CIDR {cidr}"),
                            });
                        }
                    }
                }
                EntryKind::Domain => {}
            }
        }
        None
    }

    /// Suffix match: `evil.example` blocks `evil.example` and
    /// `cdn.evil.example`, but not `notevil.example` or `evil.example.eo`.
    pub fn match_domain(&self, domain: &str) -> Option<Match> {
        let domain = normalize_domain(domain)?;
        for entry in &self.entries {
            if entry.kind != EntryKind::Domain {
                continue;
            }
            let listed = entry.value.as_str();
            if domain == listed || domain.ends_with(&format!(".{listed}")) {
                return Some(Match {
                    entry: entry.clone(),
                    matched_by: "domain suffix".into(),
                });
            }
        }
        None
    }

    /// Match either an IP literal or a domain/hostname.
    pub fn match_target(&self, target: &str) -> Option<Match> {
        let target = target.trim();
        if let Ok(ip) = Ipv4Addr::from_str(target) {
            return self.match_ip(ip);
        }
        self.match_domain(target)
    }
}

/// Parse a plain-text blocklist: one IP / CIDR / domain per line,
/// `#`/`;` comments and blank lines ignored (hosts-file style
/// `0.0.0.0 domain` lines are also understood).
pub fn parse_blocklist_lines(text: &str, source: Option<&str>) -> Blocklist {
    let mut list = Blocklist::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let line = line.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // hosts style: "0.0.0.0 ads.example" -> take the hostname.
        let fields: Vec<&str> = line.split_whitespace().collect();
        let candidate = if fields.len() >= 2
            && Ipv4Addr::from_str(fields[0]).is_ok()
            && normalize_domain(fields[1]).is_some()
        {
            fields[1]
        } else {
            fields[0]
        };
        list.add_raw(candidate, source);
    }
    list
}

/// One Feodo Tracker record. Fields beyond these exist (ASN, country, ...)
/// and are ignored; everything is optional because the feed has had nulls.
#[derive(Debug, Deserialize)]
struct FeodoRecord {
    #[serde(default)]
    ip_address: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    malware: Option<String>,
    #[serde(default)]
    first_seen: Option<String>,
}

/// Parse abuse.ch Feodo Tracker `ipblocklist.json` (a JSON array).
///
/// Only `status == "online"` C2s are kept when a status is present: offline
/// IPs get reassigned to innocent hosts, and blocking them would be a false
/// positive factory. Hostnames, when present, become domain entries too.
pub fn parse_feodo_json(text: &str) -> Result<Blocklist> {
    let records: Vec<FeodoRecord> = serde_json::from_str(text)?;
    let mut list = Blocklist {
        entries: Vec::new(),
        source_url: Some(DEFAULT_FEED_URL.to_string()),
    };
    for rec in records {
        if let Some(status) = &rec.status {
            if !status.eq_ignore_ascii_case("online") {
                continue;
            }
        }
        if let Some(ip) = rec.ip_address.as_deref().and_then(|s| Ipv4Addr::from_str(s.trim()).ok()) {
            list.entries.push(BlockEntry {
                value: ip.to_string(),
                kind: EntryKind::Ip,
                source: Some("abuse.ch Feodo Tracker".into()),
                malware: rec.malware.clone(),
                first_seen: rec.first_seen.clone(),
            });
        }
        if let Some(host) = rec.hostname.as_deref() {
            if let Some(domain) = normalize_domain(host) {
                list.entries.push(BlockEntry {
                    value: domain,
                    kind: EntryKind::Domain,
                    source: Some("abuse.ch Feodo Tracker".into()),
                    malware: rec.malware.clone(),
                    first_seen: rec.first_seen.clone(),
                });
            }
        }
    }
    Ok(list)
}

/// Cached blocklist with fetch time + TTL. Offline-safe: a stale cache is
/// still returned for matching (flagged via [`BlocklistCache::is_stale`]),
/// because yesterday's C2 list beats no list at all.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlocklistCache {
    pub blocklist: Blocklist,
    pub fetched_at_unix: u64,
    pub ttl_secs: u64,
}

impl BlocklistCache {
    pub fn new(blocklist: Blocklist, fetched_at_unix: u64, ttl_secs: u64) -> Self {
        BlocklistCache {
            blocklist,
            fetched_at_unix,
            ttl_secs,
        }
    }

    pub fn age_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.fetched_at_unix)
    }

    pub fn is_stale(&self, now: u64) -> bool {
        self.age_secs(now) > self.ttl_secs
    }

    /// Usable for matching right now — including when stale/offline, as long
    /// as it has entries. Callers should still try to refresh when stale.
    pub fn usable_offline(&self) -> bool {
        !self.blocklist.is_empty()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        std::fs::write(path, serde_json::to_string(self)?)?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(serde_json::from_str(&text)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// Fetch a feed over HTTPS via system `curl` and parse it. JSON arrays are
/// treated as Feodo format; anything else as a plain-text list. No API key
/// is needed for the default feed. Network/curl failure is an honest
/// `CommandFailed` — callers fall back to the cache.
pub fn fetch_blocklist(url: &str) -> Result<BlocklistCache> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(FirewallError::Validation(format!(
            "feed url must be http(s): {url}"
        )));
    }
    let body = run_capture(
        "curl",
        &[
            "-fsSL",
            "--max-time",
            "30",
            "-A",
            "SurakshaAI/0.1 (+https://github.com/itspsr/suraksha-ai)",
            url,
        ],
    )?;
    let trimmed = body.trim_start();
    let mut list = if trimmed.starts_with('[') {
        parse_feodo_json(&body)?
    } else {
        parse_blocklist_lines(&body, Some(url))
    };
    list.source_url = Some(url.to_string());
    Ok(BlocklistCache::new(list, now_unix(), DEFAULT_TTL_SECS))
}

pub fn fetch_default_blocklist() -> Result<BlocklistCache> {
    fetch_blocklist(DEFAULT_FEED_URL)
}

/// Brain signal for a domain/IP that is on the blocklist, or `None` if
/// clean. Severity 90 / confidence 0.95: a maintained C2 feed match is
/// strong evidence, but feeds do have rare false positives, so it is not
/// the 99/0.999 "confirmed malware" hard floor.
pub fn check_ip_or_domain(list: &Blocklist, target: &str) -> Option<Signal> {
    let m = list.match_target(target)?;
    let mut evidence = format!(
        "{} is on a malicious blocklist (matched {}: {})",
        target.trim(),
        m.matched_by,
        m.entry.value
    );
    if let Some(malware) = &m.entry.malware {
        evidence.push_str(&format!(", associated malware: {malware}"));
    }
    if let Some(source) = &m.entry.source {
        evidence.push_str(&format!(", source: {source}"));
    }
    evidence.push('.');
    Some(Signal {
        agent: AgentId::Firewall,
        kind: "blocklist_match".into(),
        severity: 90.0,
        confidence: 0.95,
        evidence,
        target: Some(target.trim().to_string()),
        target_kind: Some(TargetKind::Network),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Realistic Feodo Tracker ipblocklist.json shape (values illustrative).
    const FEODO_FIXTURE: &str = r#"[
      {
        "ip_address": "203.0.113.10",
        "port": 443,
        "status": "online",
        "hostname": "c2.bad-example.net",
        "as_number": 64500,
        "as_name": "EXAMPLE-AS",
        "country": "XX",
        "first_seen": "2026-12-20 10:15:00",
        "last_online": "2026-12-26 09:00:00",
        "malware": "Emotet"
      },
      {
        "ip_address": "198.51.100.7",
        "port": 8080,
        "status": "offline",
        "hostname": null,
        "as_number": 64501,
        "as_name": "EXAMPLE-AS-2",
        "country": "XX",
        "first_seen": "2026-11-01 00:00:00",
        "last_online": "2026-12-01 00:00:00",
        "malware": "QakBot"
      },
      {
        "ip_address": "192.0.2.55",
        "port": 443,
        "status": "online",
        "hostname": "",
        "malware": "Dridex",
        "first_seen": "2026-12-25 12:00:00"
      }
    ]"#;

    #[test]
    fn feodo_parser_keeps_online_only() {
        let list = parse_feodo_json(FEODO_FIXTURE).unwrap();
        // 2 online IPs + 1 hostname; the offline QakBot IP is dropped.
        assert_eq!(list.len(), 3);
        assert!(list.match_ip("203.0.113.10".parse().unwrap()).is_some());
        assert!(list.match_ip("198.51.100.7".parse().unwrap()).is_none());
        let m = list.match_domain("c2.bad-example.net").unwrap();
        assert_eq!(m.entry.malware.as_deref(), Some("Emotet"));
    }

    #[test]
    fn feodo_parser_rejects_garbage() {
        assert!(parse_feodo_json("not json").is_err());
        assert!(parse_feodo_json("{}").is_err());
    }

    #[test]
    fn cidr_matching() {
        let cidr = CidrV4::parse("203.0.113.0/24").unwrap();
        assert!(cidr.contains("203.0.113.0".parse().unwrap()));
        assert!(cidr.contains("203.0.113.255".parse().unwrap()));
        assert!(!cidr.contains("203.0.114.1".parse().unwrap()));
        // Non-network base address still matches its block.
        let cidr = CidrV4::parse("10.1.2.3/8").unwrap();
        assert!(cidr.contains("10.9.9.9".parse().unwrap()));
        assert!(!cidr.contains("11.0.0.1".parse().unwrap()));
        assert!(CidrV4::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(CidrV4::parse("203.0.113.10/32").unwrap().contains("203.0.113.10".parse().unwrap()));
        assert!(CidrV4::parse("203.0.113.0/33").is_none());
        assert!(CidrV4::parse("nonsense/24").is_none());
    }

    #[test]
    fn domain_suffix_matching_is_label_aware() {
        let mut list = Blocklist::new();
        assert!(list.add_raw("evil.example", None));
        assert!(list.match_domain("evil.example").is_some());
        assert!(list.match_domain("cdn.evil.example").is_some());
        assert!(list.match_domain("HTTPS://CDN.Evil.Example:8443/path").is_some());
        assert!(list.match_domain("notevil.example").is_none());
        assert!(list.match_domain("evil.example.eo").is_none());
        assert!(list.match_domain("example").is_none());
    }

    #[test]
    fn plain_text_list_with_comments_and_hosts_style() {
        let list = parse_blocklist_lines(
            "# comment\n203.0.113.0/24\n0.0.0.0 ads.bad.example\n198.51.100.9 ; trailing\n\nnot a host!!\n",
            Some("test"),
        );
        assert_eq!(list.len(), 3);
        assert!(list.match_ip("203.0.113.99".parse().unwrap()).is_some());
        assert!(list.match_domain("ads.bad.example").is_some());
    }

    #[test]
    fn cache_ttl_and_offline_use() {
        let list = parse_feodo_json(FEODO_FIXTURE).unwrap();
        let cache = BlocklistCache::new(list, 1_000, 60);
        assert!(!cache.is_stale(1_030));
        assert!(cache.is_stale(1_061));
        assert!(cache.usable_offline()); // stale but still usable
        assert_eq!(cache.age_secs(900), 0); // clock skew saturates
    }

    #[test]
    fn cache_json_round_trip_via_file() {
        let cache = BlocklistCache::new(
            parse_feodo_json(FEODO_FIXTURE).unwrap(),
            1_700_000_000,
            DEFAULT_TTL_SECS,
        );
        let path = std::env::temp_dir().join("suraksha-firewall-test-cache.json");
        cache.save(&path).unwrap();
        assert_eq!(BlocklistCache::load(&path).unwrap().unwrap(), cache);
        let _ = std::fs::remove_file(&path);
        assert!(BlocklistCache::load(&path).unwrap().is_none());
    }

    #[test]
    fn signal_for_blocklisted_ip_and_clean_target() {
        let list = parse_feodo_json(FEODO_FIXTURE).unwrap();
        let sig = check_ip_or_domain(&list, "203.0.113.10").unwrap();
        assert_eq!(sig.agent, AgentId::Firewall);
        assert_eq!(sig.kind, "blocklist_match");
        assert_eq!(sig.target_kind, Some(TargetKind::Network));
        assert!(sig.evidence.contains("Emotet"));
        // Brain integration: this alone should land Dangerous/Block.
        let assessment = suraksha_core::evaluate_risk(vec![sig]);
        assert_eq!(assessment.verdict, suraksha_core::Verdict::Dangerous);
        assert_eq!(assessment.action, suraksha_core::Action::Block);

        assert!(check_ip_or_domain(&list, "8.8.8.8").is_none());
        assert!(check_ip_or_domain(&list, "example.com").is_none());
    }

    #[test]
    fn normalize_domain_cases() {
        assert_eq!(
            normalize_domain("https://Sub.Example.COM:443/a?b=1").as_deref(),
            Some("sub.example.com")
        );
        assert_eq!(normalize_domain("example.com.").as_deref(), Some("example.com"));
        assert_eq!(normalize_domain("*.evil.example").as_deref(), Some("evil.example"));
        assert!(normalize_domain("localhost").is_none());
        assert!(normalize_domain("").is_none());
        assert!(normalize_domain("bad..example").is_none());
    }
}
