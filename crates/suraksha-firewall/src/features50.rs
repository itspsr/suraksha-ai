//! v0.4.0 "features 50" additions, Agent B (Network 21–30):
//! - 21 DNS shield ............ [`DnsShield`], [`hosts_file_export`], [`doh_providers`]
//! - 22 per-app usage ......... [`aggregate_per_app`]
//! - 23 tracker blocker ....... [`TRACKER_DOMAINS`], [`tracker_dnr_rules_json`]
//! - 24 VPN leak analysis ..... [`assess_vpn_leak`] (pure logic on caller-supplied facts)
//! - 25 router check .......... [`parse_default_gateways`], [`classify_router_port`]
//! - 26 public Wi-Fi guard .... [`assess_public_wifi_trigger`] (kept here with
//!   the existing `wifi_guard`, not in realtime)
//! - 27 Bluetooth parsers ..... [`parse_bluetooth_linux`] / `_macos` / `_windows`
//! - 28 hotspot clients ....... [`parse_netsh_hostednetwork`], [`parse_iw_station_dump`],
//!   [`parse_nmcli_hotspot_clients`]
//! - 29 coarse geo-IP ......... [`lookup_geo_coarse`] (offline, deliberately coarse)
//! - 30 bandwidth anomaly ..... [`detect_bandwidth_anomalies`]
//! (11 + 20 live in `suraksha-realtime::features50`;
//!  12–14, 16–19 live in `suraksha-scan::features50`.)
//!
//! Honest limits: nothing here probes the network. The router check
//! classifies ports the *user* reports/checks themselves and parses
//! gateway info from OS command output the caller already collected —
//! there is deliberately no port-scanning code. VPN-leak and geo-IP
//! results are only as good as the caller-supplied facts / bundled
//! coarse table; geo-IP is region-level and must not drive decisions.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::Ipv4Addr;

use crate::blocklist::normalize_domain;
use crate::exposure::risky_port_info;
use crate::wifi::WifiSecurity;
use crate::wifi_guard::{assess_wifi, GuardLevel};

// =====================================================================
// 21. DNS shield
// =====================================================================

/// Domain blocklist with subdomain matching: blocking `evil.example`
/// also blocks `cdn.evil.example`, but not `notevil.example`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsShield {
    blocked: HashSet<String>,
}

impl DnsShield {
    pub fn new<'a>(domains: impl IntoIterator<Item = &'a str>) -> Self {
        let mut shield = DnsShield::default();
        for d in domains {
            shield.add(d);
        }
        shield
    }

    /// Add a domain (URL-ish input is normalized). Returns false if the
    /// input is not a plausible domain.
    pub fn add(&mut self, domain: &str) -> bool {
        match normalize_domain(domain) {
            Some(d) => {
                self.blocked.insert(d);
                true
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.blocked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocked.is_empty()
    }

    /// The blocklist entry that matched (exact or parent domain).
    pub fn matched_rule(&self, domain: &str) -> Option<String> {
        let domain = normalize_domain(domain)?;
        // Walk suffixes: a.b.evil.example -> b.evil.example -> evil.example
        let mut rest = domain.as_str();
        loop {
            if self.blocked.contains(rest) {
                return Some(rest.to_string());
            }
            match rest.split_once('.') {
                Some((_, tail)) if tail.contains('.') => rest = tail,
                _ => return None,
            }
        }
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        self.matched_rule(domain).is_some()
    }

    /// Sorted blocked domains.
    pub fn domains(&self) -> Vec<String> {
        let mut v: Vec<_> = self.blocked.iter().cloned().collect();
        v.sort();
        v
    }
}

/// Render domains as a hosts-file block (sinkholed to `sinkhole`,
/// normally `0.0.0.0`). Invalid entries are dropped, output sorted and
/// deduplicated. This only *generates text* — writing the system hosts
/// file needs admin rights and is an explicit caller action.
pub fn hosts_file_export<'a>(
    domains: impl IntoIterator<Item = &'a str>,
    sinkhole: Ipv4Addr,
) -> String {
    let set: BTreeSet<String> = domains
        .into_iter()
        .filter_map(normalize_domain)
        .collect();
    let mut out = String::from("# SurakshaAI DNS shield / tracker block (generated)\n");
    for d in set {
        out.push_str(&format!("{sinkhole} {d}\n"));
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohProvider {
    pub name: String,
    pub url: String,
    pub bootstrap_ips: Vec<String>,
    pub note: String,
}

/// Well-known DNS-over-HTTPS providers (config data for the UI; this
/// crate does not switch the user's DNS by itself).
pub fn doh_providers() -> Vec<DohProvider> {
    let mk = |name: &str, url: &str, ips: &[&str], note: &str| DohProvider {
        name: name.into(),
        url: url.into(),
        bootstrap_ips: ips.iter().map(|s| s.to_string()).collect(),
        note: note.into(),
    };
    vec![
        mk(
            "Cloudflare",
            "https://cloudflare-dns.com/dns-query",
            &["1.1.1.1", "1.0.0.1"],
            "Fast; also offers 1.1.1.2 (malware-blocking) and 1.1.1.3 (+adult-content blocking).",
        ),
        mk(
            "Google",
            "https://dns.google/dns-query",
            &["8.8.8.8", "8.8.4.4"],
            "Very reliable; queries go to Google.",
        ),
        mk(
            "Quad9",
            "https://dns.quad9.net/dns-query",
            &["9.9.9.9", "149.112.112.112"],
            "Blocks known malicious domains; privacy-focused non-profit.",
        ),
        mk(
            "AdGuard",
            "https://dns.adguard-dns.com/dns-query",
            &["94.140.14.14", "94.140.15.15"],
            "Blocks ads/trackers at DNS level.",
        ),
        mk(
            "NextDNS",
            "https://dns.nextdns.io/dns-query",
            &["45.90.28.0", "45.90.30.0"],
            "Customisable blocklists; needs a (free) account config id for full features.",
        ),
    ]
}

// =====================================================================
// 22. Per-app usage aggregation
// =====================================================================

/// One observed connection's byte counts, as supplied by the caller's
/// monitor (this crate does not count packets itself).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRecord {
    pub app: String,
    pub remote_host: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub started_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUsage {
    pub app: String,
    pub connections: usize,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub bytes_total: u64,
    pub distinct_hosts: usize,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
}

/// Aggregate connection records per app, heaviest first.
pub fn aggregate_per_app(records: &[ConnectionRecord]) -> Vec<AppUsage> {
    let mut by_app: BTreeMap<String, (AppUsage, HashSet<String>)> = BTreeMap::new();
    for r in records {
        let (usage, hosts) = by_app.entry(r.app.clone()).or_insert_with(|| {
            (
                AppUsage {
                    app: r.app.clone(),
                    connections: 0,
                    bytes_up: 0,
                    bytes_down: 0,
                    bytes_total: 0,
                    distinct_hosts: 0,
                    first_seen_unix: r.started_unix,
                    last_seen_unix: r.started_unix,
                },
                HashSet::new(),
            )
        });
        usage.connections += 1;
        usage.bytes_up = usage.bytes_up.saturating_add(r.bytes_up);
        usage.bytes_down = usage.bytes_down.saturating_add(r.bytes_down);
        usage.first_seen_unix = usage.first_seen_unix.min(r.started_unix);
        usage.last_seen_unix = usage.last_seen_unix.max(r.started_unix);
        if let Some(h) = &r.remote_host {
            hosts.insert(h.to_ascii_lowercase());
        }
    }
    let mut out: Vec<AppUsage> = by_app
        .into_values()
        .map(|(mut u, hosts)| {
            u.bytes_total = u.bytes_up.saturating_add(u.bytes_down);
            u.distinct_hosts = hosts.len();
            u
        })
        .collect();
    out.sort_by(|a, b| b.bytes_total.cmp(&a.bytes_total).then(a.app.cmp(&b.app)));
    out
}

/// Top remote hosts by total bytes across all records.
pub fn top_hosts(records: &[ConnectionRecord], limit: usize) -> Vec<(String, u64)> {
    let mut by_host: BTreeMap<String, u64> = BTreeMap::new();
    for r in records {
        if let Some(h) = &r.remote_host {
            *by_host.entry(h.to_ascii_lowercase()).or_default() +=
                r.bytes_up.saturating_add(r.bytes_down);
        }
    }
    let mut out: Vec<_> = by_host.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    out.truncate(limit);
    out
}

// =====================================================================
// 23. Tracker blocker
// =====================================================================

/// Bundled well-known advertising/analytics tracker domains (50).
/// This is a small starter list, not a full filter list like EasyList;
/// the UI should say so and allow user additions.
pub const TRACKER_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googleadservices.com",
    "connect.facebook.net",
    "scorecardresearch.com",
    "quantserve.com",
    "outbrain.com",
    "taboola.com",
    "criteo.com",
    "adsrvr.org",
    "amazon-adsystem.com",
    "adnxs.com",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "smartadserver.com",
    "moatads.com",
    "adsafeprotected.com",
    "serving-sys.com",
    "2mdn.net",
    "adform.net",
    "bidswitch.net",
    "sharethrough.com",
    "triplelift.com",
    "lijit.com",
    "sovrn.com",
    "yieldmo.com",
    "gumgum.com",
    "teads.tv",
    "spotxchange.com",
    "chartbeat.com",
    "parsely.com",
    "hotjar.com",
    "fullstory.com",
    "api.mixpanel.com",
    "api.segment.io",
    "api.amplitude.com",
    "clarity.ms",
    "bat.bing.com",
    "analytics.twitter.com",
    "ads.linkedin.com",
    "snap.licdn.com",
    "ads.yahoo.com",
    "advertising.com",
    "mathtag.com",
    "bluekai.com",
    "demdex.net",
];

pub fn is_tracker_domain(domain: &str) -> bool {
    let Some(domain) = normalize_domain(domain) else {
        return false;
    };
    TRACKER_DOMAINS
        .iter()
        .any(|t| domain == *t || domain.ends_with(&format!(".{t}")))
}

/// Chrome MV3 `declarativeNetRequest` rules JSON blocking the tracker
/// list (plus any `extra` domains). Rule ids start at `start_id`.
/// Returns pretty JSON text ready to ship as a ruleset file.
pub fn tracker_dnr_rules_json<'a>(
    start_id: u32,
    extra: impl IntoIterator<Item = &'a str>,
) -> String {
    let mut domains: BTreeSet<String> = TRACKER_DOMAINS.iter().map(|s| s.to_string()).collect();
    for d in extra {
        if let Some(d) = normalize_domain(d) {
            domains.insert(d);
        }
    }
    let rules: Vec<serde_json::Value> = domains
        .iter()
        .enumerate()
        .map(|(i, domain)| {
            serde_json::json!({
                "id": start_id + i as u32,
                "priority": 1,
                "action": { "type": "block" },
                "condition": {
                    "urlFilter": format!("||{domain}^"),
                    "resourceTypes": ["script", "image", "xmlhttprequest", "sub_frame", "ping", "media", "font", "stylesheet", "websocket", "other"]
                }
            })
        })
        .collect();
    serde_json::to_string_pretty(&rules).unwrap_or_else(|_| "[]".to_string())
}

/// Hosts-file export of the tracker list (sinkhole 0.0.0.0).
pub fn tracker_hosts_export() -> String {
    hosts_file_export(TRACKER_DOMAINS.iter().copied(), Ipv4Addr::new(0, 0, 0, 0))
}

// =====================================================================
// 24. VPN leak analysis (pure logic)
// =====================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsResolverKind {
    Loopback,
    PrivateLan,
    KnownPublic(String),
    PublicUnknown,
}

pub fn classify_dns_resolver(ip: Ipv4Addr) -> DnsResolverKind {
    if ip.is_loopback() {
        return DnsResolverKind::Loopback;
    }
    if ip.is_private() || ip.is_link_local() {
        return DnsResolverKind::PrivateLan;
    }
    let known = match ip.to_string().as_str() {
        "8.8.8.8" | "8.8.4.4" => Some("Google"),
        "1.1.1.1" | "1.0.0.1" | "1.1.1.2" | "1.1.1.3" => Some("Cloudflare"),
        "9.9.9.9" | "149.112.112.112" => Some("Quad9"),
        "94.140.14.14" | "94.140.15.15" => Some("AdGuard"),
        "208.67.222.222" | "208.67.220.220" => Some("OpenDNS"),
        _ => None,
    };
    match known {
        Some(name) => DnsResolverKind::KnownPublic(name.to_string()),
        None => DnsResolverKind::PublicUnknown,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnLeakInput {
    pub vpn_connected: bool,
    /// Public IP as seen from outside (caller fetched it).
    pub public_ip: Option<String>,
    /// Exit IPs the VPN provider says traffic should come from.
    pub expected_exit_ips: Vec<String>,
    /// DNS resolvers the system is actually using.
    pub dns_resolvers: Vec<String>,
    /// Resolvers the VPN is supposed to provide (empty = unknown).
    pub vpn_dns_ips: Vec<String>,
    /// Resolvers belonging to the ISP (empty = unknown).
    pub isp_dns_ips: Vec<String>,
    /// Public IPv6 address visible outside, if any.
    pub public_ipv6: Option<String>,
    /// Whether the VPN tunnel is expected to carry IPv6.
    pub vpn_supports_ipv6: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnVerdict {
    NotConnected,
    NoLeakDetected,
    PossibleLeak,
    Leak,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnLeakAssessment {
    pub verdict: VpnVerdict,
    pub findings: Vec<String>,
}

/// Analyse caller-supplied facts. "No leak detected" means the facts
/// given show no leak — it is not proof the VPN is leak-free.
pub fn assess_vpn_leak(input: &VpnLeakInput) -> VpnLeakAssessment {
    let mut findings = Vec::new();
    if !input.vpn_connected {
        findings.push("VPN is not connected — traffic uses the normal connection.".into());
        return VpnLeakAssessment {
            verdict: VpnVerdict::NotConnected,
            findings,
        };
    }
    let mut leak = false;
    let mut possible = false;

    if let Some(public) = &input.public_ip {
        if !input.expected_exit_ips.is_empty()
            && !input.expected_exit_ips.iter().any(|e| e == public)
        {
            leak = true;
            findings.push(format!(
                "Public IP {public} is not one of the VPN's expected exit IPs — traffic may be bypassing the tunnel."
            ));
        }
    } else {
        possible = true;
        findings.push("Public IP unknown — exit-IP leak check could not run.".into());
    }

    for resolver in &input.dns_resolvers {
        if input.isp_dns_ips.iter().any(|i| i == resolver) {
            leak = true;
            findings.push(format!(
                "DNS resolver {resolver} belongs to the ISP — DNS leak: your ISP can see which sites you look up."
            ));
            continue;
        }
        if !input.vpn_dns_ips.is_empty() && !input.vpn_dns_ips.iter().any(|v| v == resolver) {
            if let Ok(ip) = resolver.parse::<Ipv4Addr>() {
                match classify_dns_resolver(ip) {
                    DnsResolverKind::Loopback | DnsResolverKind::PrivateLan => {
                        possible = true;
                        findings.push(format!(
                            "DNS resolver {resolver} is on the local network, not the VPN's — queries may leave the tunnel."
                        ));
                    }
                    kind => {
                        possible = true;
                        findings.push(format!(
                            "DNS resolver {resolver} ({kind:?}) is not the VPN's resolver."
                        ));
                    }
                }
            }
        }
    }
    if input.dns_resolvers.is_empty() {
        possible = true;
        findings.push("DNS resolvers unknown — DNS leak check could not run.".into());
    }

    if let Some(v6) = &input.public_ipv6 {
        if !input.vpn_supports_ipv6 {
            leak = true;
            findings.push(format!(
                "Public IPv6 {v6} is visible but the VPN does not carry IPv6 — IPv6 leak."
            ));
        }
    }

    let verdict = if leak {
        VpnVerdict::Leak
    } else if possible {
        VpnVerdict::PossibleLeak
    } else {
        findings.push("Exit IP and DNS match the VPN's expected values.".into());
        VpnVerdict::NoLeakDetected
    };
    VpnLeakAssessment { verdict, findings }
}

// =====================================================================
// 25. Router check (parse + classify + guide; NO probing)
// =====================================================================

fn parse_ipv4_token(s: &str) -> Option<Ipv4Addr> {
    s.trim()
        .trim_matches(|c| c == ',' || c == ';' || c == '(' || c == ')')
        .parse()
        .ok()
}

/// Extract default-gateway IPv4 addresses from OS command output the
/// caller already ran: Windows `ipconfig` / `route print`, Linux
/// `ip route` / `route -n`, macOS `netstat -rn` / `route -n get default`.
/// Deduplicated, in order seen. This never sends network traffic.
pub fn parse_default_gateways(text: &str) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let push = |ip: Ipv4Addr, out: &mut Vec<Ipv4Addr>| {
        if !ip.is_unspecified() && !out.contains(&ip) {
            out.push(ip);
        }
    };
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if lower.contains("default gateway") {
            // ipconfig: "Default Gateway . . . . . : 192.168.1.1"
            if let Some((_, after)) = line.rsplit_once(':') {
                if let Some(ip) = parse_ipv4_token(after) {
                    push(ip, &mut out);
                }
            }
        } else if lower.starts_with("default via ") {
            // ip route: "default via 192.168.1.1 dev wlan0 ..."
            if let Some(ip) = tokens.get(2).and_then(|t| parse_ipv4_token(t)) {
                push(ip, &mut out);
            }
        } else if lower.starts_with("default") && tokens.len() >= 2 {
            // netstat -rn (macOS): "default 192.168.1.1 UGScg en0"
            // route -n get default: "gateway: 192.168.1.1" handled below.
            if let Some(ip) = parse_ipv4_token(tokens[1]) {
                push(ip, &mut out);
            }
        } else if lower.trim_start().starts_with("gateway:") {
            if let Some(ip) = tokens.get(1).and_then(|t| parse_ipv4_token(t)) {
                push(ip, &mut out);
            }
        } else if tokens.len() >= 3
            && tokens[0] == "0.0.0.0"
            && (tokens[1] == "0.0.0.0" || tokens[2] == "0.0.0.0")
        {
            // route print (Windows): "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.5 25"
            // route -n (Linux):      "0.0.0.0 192.168.1.1 0.0.0.0 UG 0 0 0 wlan0"
            // Linux form has the gateway in column 2, Windows in column 3.
            let gw = if tokens[2] == "0.0.0.0" {
                tokens.get(1)
            } else {
                tokens.get(2)
            };
            if let Some(ip) = gw.and_then(|t| parse_ipv4_token(t)) {
                push(ip, &mut out);
            }
        }
    }
    out
}

/// Admin-page URLs to *show the user* for their gateway (they open it
/// themselves in a browser; we do not fetch/probe it).
pub fn router_admin_urls(gateway: Ipv4Addr) -> Vec<String> {
    vec![
        format!("http://{gateway}/"),
        format!("https://{gateway}/"),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterPortRisk {
    pub port: u16,
    pub service: String,
    /// 0..=100 if this port is reachable from the internet/WAN side.
    pub wan_severity: f64,
    pub advice: String,
}

/// Classify a router port the *user* checked (e.g. in the router admin
/// page or a port-forward list). Classification + guidance only —
/// SurakshaAI does not scan/probe the router.
pub fn classify_router_port(port: u16) -> RouterPortRisk {
    let (service, severity, advice): (&str, f64, &str) = match port {
        80 => ("Router admin (HTTP)", 70.0, "Admin page over plain HTTP must never be reachable from the internet; disable remote management."),
        443 => ("Router admin (HTTPS)", 55.0, "Remote management over HTTPS is still an attack surface; disable unless you truly need it."),
        8080 | 8443 => ("Alternate admin/web", 65.0, "Often a second admin interface; disable remote access."),
        53 => ("DNS", 60.0, "An open DNS resolver on the WAN is abused for amplification attacks; the router should only answer DNS on the LAN."),
        161 => ("SNMP", 75.0, "SNMP (often community 'public') leaks router info; disable on WAN."),
        7547 => ("TR-069 / CWMP", 80.0, "ISP remote-management port; historically exploited by Mirai-style worms. Ask ISP / disable if possible."),
        1900 => ("UPnP", 70.0, "UPnP lets apps open ports silently; disable UPnP on the router."),
        22 => ("SSH", 65.0, "Router SSH exposed to the internet will be brute-forced; LAN-only or disable."),
        _ => {
            if let Some(info) = risky_port_info(port) {
                return RouterPortRisk {
                    port,
                    service: info.service.to_string(),
                    wan_severity: info.base_severity,
                    advice: info.advice.to_string(),
                };
            }
            (
                "Unknown/other",
                25.0,
                "Unknown open port: identify which device/service forwarded it; remove port-forwards you do not recognise.",
            )
        }
    };
    RouterPortRisk {
        port,
        service: service.to_string(),
        wan_severity: severity,
        advice: advice.to_string(),
    }
}

/// User-triggered, local-only router hardening checklist (guide data).
pub fn router_check_guide() -> Vec<String> {
    vec![
        "Open the router admin page yourself (gateway address shown by SurakshaAI) and log in.".into(),
        "Change the default admin password; keep it different from the Wi-Fi password.".into(),
        "Wi-Fi security: WPA2-AES or WPA3, password 12+ characters, WPS OFF.".into(),
        "Remote management / WAN admin access: OFF. UPnP: OFF unless a device truly needs it.".into(),
        "Review port-forwarding list: delete entries you do not recognise.".into(),
        "Update router firmware from the manufacturer's site/app.".into(),
        "Guest network ON for visitors/IoT, separate from your main network.".into(),
        "Note: SurakshaAI does not scan your router — this check is guidance for settings only you can see after logging in.".into(),
    ]
}

// =====================================================================
// 26. Public Wi-Fi guard trigger logic
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicWifiContext {
    pub ssid: Option<String>,
    pub security: WifiSecurity,
    /// User has marked this network as home/trusted before.
    pub is_known_network: bool,
    pub captive_portal_suspected: bool,
    pub vpn_active: bool,
    /// File/printer sharing or discoverable mode is on.
    pub sharing_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicWifiTrigger {
    pub should_warn: bool,
    pub level: GuardLevel,
    pub reasons: Vec<String>,
    pub actions: Vec<String>,
}

const PUBLIC_SSID_HINTS: &[&str] = &[
    "free wifi", "freewifi", "guest", "cafe", "coffee", "hotel", "airport",
    "railway", "station", "mall", "public", "hotspot", "jio", "airtel_xstream",
];

/// Decide whether joining/being on this network should trigger a
/// warning. `previous_ssid` lets the caller warn on *change* to a new
/// network rather than nagging continuously.
pub fn assess_public_wifi_trigger(
    previous_ssid: Option<&str>,
    ctx: &PublicWifiContext,
) -> PublicWifiTrigger {
    let mut reasons = Vec::new();
    let mut actions = Vec::new();
    let auth = match ctx.security {
        WifiSecurity::Open => "Open",
        WifiSecurity::Wep => "Open",
        WifiSecurity::Wpa => "WPA-Personal",
        WifiSecurity::Wpa2 => "WPA2-Personal",
        WifiSecurity::Wpa3 | WifiSecurity::Wpa2Wpa3 => "WPA3-Personal",
        WifiSecurity::Unknown => "",
    };
    let enc = if ctx.security == WifiSecurity::Wep { "WEP" } else { "" };
    let base = assess_wifi(auth, enc);
    let mut level = base.level;

    let ssid_lower = ctx.ssid.clone().unwrap_or_default().to_ascii_lowercase();
    let looks_public = PUBLIC_SSID_HINTS.iter().any(|h| ssid_lower.contains(h));
    let is_new_network = match (previous_ssid, ctx.ssid.as_deref()) {
        (Some(prev), Some(now)) => prev != now,
        (None, Some(_)) => true,
        _ => false,
    };

    if ctx.is_known_network {
        return PublicWifiTrigger {
            should_warn: false,
            level: GuardLevel::Ok,
            reasons: vec!["Known/trusted network".into()],
            actions: vec![],
        };
    }
    if matches!(ctx.security, WifiSecurity::Open | WifiSecurity::Wep) {
        reasons.push(base.label.clone());
        actions.extend(base.actions.iter().cloned());
    }
    if looks_public && is_new_network {
        reasons.push(format!(
            "New network that looks public: {}",
            ctx.ssid.as_deref().unwrap_or("(hidden SSID)")
        ));
        if level == GuardLevel::Ok {
            level = GuardLevel::Warn;
        }
    }
    if ctx.captive_portal_suspected {
        reasons.push("Captive portal suspected — login pages on public Wi-Fi are a phishing favourite; never enter bank/UPI passwords there.".into());
        if level == GuardLevel::Ok {
            level = GuardLevel::Warn;
        }
    }
    if ctx.sharing_enabled && (looks_public || matches!(ctx.security, WifiSecurity::Open)) {
        reasons.push("File/printer sharing is ON on a public-looking network.".into());
        actions.push("Turn sharing/discoverable mode OFF on public networks.".into());
        if level == GuardLevel::Ok {
            level = GuardLevel::Warn;
        }
    }
    if !ctx.vpn_active && matches!(level, GuardLevel::Danger | GuardLevel::Warn) {
        actions.push("Use mobile data for bank/UPI, or a trusted VPN.".into());
    }
    let should_warn = matches!(level, GuardLevel::Danger | GuardLevel::Warn)
        && (is_new_network || !reasons.is_empty());
    PublicWifiTrigger {
        should_warn,
        level,
        reasons,
        actions,
    }
}

// =====================================================================
// 27. Bluetooth paired-device parsers
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BluetoothDevice {
    pub name: String,
    /// Normalized `AA:BB:CC:DD:EE:FF` uppercase.
    pub address: String,
    pub connected: Option<bool>,
    pub paired: bool,
}

/// Find a MAC address (`AA:BB:...` or `AA-BB-...`) in a token/line.
fn find_mac(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    for sep in [b':', b'-'] {
        if bytes.len() < 17 {
            continue;
        }
        for i in 0..=bytes.len() - 17 {
            let w = &bytes[i..i + 17];
            let ok = (0..6).all(|g| {
                is_hex(w[g * 3]) && is_hex(w[g * 3 + 1]) && (g == 5 || w[g * 3 + 2] == sep)
            });
            if ok {
                return Some(
                    text[i..i + 17]
                        .to_ascii_uppercase()
                        .replace('-', ":"),
                );
            }
        }
    }
    None
}

/// Linux `bluetoothctl devices` / `bluetoothctl paired-devices`:
/// `Device AA:BB:CC:DD:EE:FF My Headphones`
pub fn parse_bluetooth_linux(text: &str) -> Vec<BluetoothDevice> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("Device ") else {
            continue;
        };
        let Some((addr, name)) = rest.split_once(' ') else {
            continue;
        };
        if let Some(address) = find_mac(addr) {
            out.push(BluetoothDevice {
                name: name.trim().to_string(),
                address,
                connected: None,
                paired: true,
            });
        }
    }
    out
}

/// macOS `system_profiler SPBluetoothDataType` (paired devices with
/// `Address:` / `Connected:` fields) and `blueutil --paired` lines:
/// `address: aa-bb-..., connected (master, ...), ..., name: "AirPods"`
pub fn parse_bluetooth_macos(text: &str) -> Vec<BluetoothDevice> {
    let mut out = Vec::new();
    // blueutil one-line format.
    for line in text.lines() {
        if line.contains("address:") && line.contains("name:") {
            if let Some(address) = find_mac(line) {
                let name = line
                    .rsplit("name:")
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_string();
                out.push(BluetoothDevice {
                    name,
                    address,
                    connected: Some(line.contains("connected") && !line.contains("not connected")),
                    paired: true,
                });
            }
        }
    }
    if !out.is_empty() {
        return out;
    }
    // system_profiler block format: device name is a line ending in ':'
    // followed by indented Address:/Connected: fields.
    let mut current_name: Option<String> = None;
    let mut current: Option<BluetoothDevice> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Address:") {
            if let Some(address) = find_mac(rest) {
                current = Some(BluetoothDevice {
                    name: current_name.clone().unwrap_or_default(),
                    address,
                    connected: None,
                    paired: true,
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("Connected:") {
            if let Some(dev) = current.as_mut() {
                dev.connected = Some(rest.trim().eq_ignore_ascii_case("yes"));
            }
        } else if trimmed.ends_with(':')
            && trimmed.matches(':').count() == 1
            && !trimmed.is_empty()
            && !["Bluetooth Controller", "Connected", "Not Connected", "Paired", "Bluetooth"]
                .contains(&trimmed.trim_end_matches(':'))
        {
            if let Some(dev) = current.take() {
                if !dev.name.is_empty() {
                    out.push(dev);
                }
            }
            current_name = Some(trimmed.trim_end_matches(':').to_string());
        }
    }
    if let Some(dev) = current.take() {
        if !dev.name.is_empty() {
            out.push(dev);
        }
    }
    out
}

/// Windows: `Get-PnpDevice -Class Bluetooth` table and registry-style
/// listings. Lines carrying a 12-hex-digit device id
/// (`BTHENUM\Dev_AABBCCDDEEFF\...`) or a MAC are parsed; the friendly
/// name is taken from the same line when present.
pub fn parse_bluetooth_windows(text: &str) -> Vec<BluetoothDevice> {
    let mut out = Vec::new();
    for line in text.lines() {
        let address = find_mac(line).or_else(|| {
            // Dev_AABBCCDDEEFF
            let upper = line.to_ascii_uppercase();
            let pos = upper.find("DEV_")?;
            let hex: String = upper[pos + 4..]
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .collect();
            if hex.len() == 12 {
                Some(
                    (0..6)
                        .map(|i| &hex[i * 2..i * 2 + 2])
                        .collect::<Vec<_>>()
                        .join(":"),
                )
            } else {
                None
            }
        });
        let Some(address) = address else { continue };
        if out.iter().any(|d: &BluetoothDevice| d.address == address) {
            continue;
        }
        // Name: text after the last '|' or trailing words after Bluetooth class.
        let name = line
            .rsplit('|')
            .next()
            .unwrap_or(line)
            .trim()
            .trim_end_matches(|c: char| c.is_ascii_hexdigit() || c == ':' || c == '-')
            .trim()
            .to_string();
        let lower = line.to_ascii_lowercase();
        out.push(BluetoothDevice {
            name: if name.is_empty() { "Bluetooth device".into() } else { name },
            address,
            connected: if lower.contains(" ok ") || lower.starts_with("ok") {
                Some(true)
            } else if lower.contains("unknown") || lower.contains("error") {
                Some(false)
            } else {
                None
            },
            paired: true,
        });
    }
    out
}

// =====================================================================
// 28. Hotspot client parsers
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HotspotClient {
    pub mac: String,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub signal_dbm: Option<i32>,
}

/// Windows `netsh wlan show hostednetwork`:
/// ```text
///     Number of clients             : 1
///         00:11:22:33:44:55        Authenticated
/// ```
pub fn parse_netsh_hostednetwork(text: &str) -> Vec<HotspotClient> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(mac) = find_mac(line) {
            if !out.iter().any(|c: &HotspotClient| c.mac == mac) {
                out.push(HotspotClient {
                    mac,
                    ip: None,
                    hostname: None,
                    signal_dbm: None,
                });
            }
        }
    }
    out
}

/// Linux `iw dev <iface> station dump`:
/// ```text
/// Station 00:11:22:33:44:55 (on wlan0)
///         signal:         -45 dBm
/// ```
pub fn parse_iw_station_dump(text: &str) -> Vec<HotspotClient> {
    let mut out: Vec<HotspotClient> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Station ") {
            if let Some(mac) = find_mac(rest) {
                out.push(HotspotClient {
                    mac,
                    ip: None,
                    hostname: None,
                    signal_dbm: None,
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("signal:") {
            if let Some(last) = out.last_mut() {
                last.signal_dbm = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok());
            }
        }
    }
    out
}

/// nmcli-based hotspot client listing. Note: `nmcli` itself does not
/// enumerate hotspot clients; NetworkManager setups typically surface
/// them via DHCP lease lines. This parser accepts lease-style lines
/// (`<mac> <ip> <hostname>`) as produced from NM/dnsmasq lease data so
/// the UI can show who is connected to the user's hotspot.
pub fn parse_nmcli_hotspot_clients(text: &str) -> Vec<HotspotClient> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(mac) = find_mac(line) else { continue };
        let mut ip = None;
        let mut hostname = None;
        for token in line.split_whitespace() {
            if token.parse::<Ipv4Addr>().is_ok() {
                ip = Some(token.to_string());
            } else if find_mac(token).is_none()
                && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                && token.contains(|c: char| c.is_ascii_alphabetic())
            {
                hostname = Some(token.to_string());
            }
        }
        if !out.iter().any(|c: &HotspotClient| c.mac == mac) {
            out.push(HotspotClient {
                mac,
                ip,
                hostname,
                signal_dbm: None,
            });
        }
    }
    out
}

// =====================================================================
// 29. Coarse offline geo-IP (bundled table, labelled coarse)
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoCoarse {
    /// ISO-ish country code where the block is predominantly one
    /// country, else a region code (`APAC`, `EU`, `LATAM`, `AF`, `NA`).
    pub code: String,
    pub label: String,
    /// Always true: this table is first-octet coarse and can be wrong
    /// for any specific address (allocations move, anycast, VPNs).
    pub coarse: bool,
    pub note: String,
}

/// (first octet, code, label). Deliberately coarse: many /8s are split
/// across countries; entries name the predominant region only. Do NOT
/// use for access decisions — display context only.
const GEO_COARSE_TABLE: &[(u8, &str, &str)] = &[
    (1, "APAC", "Asia-Pacific (APNIC)"),
    (5, "EU", "Europe (RIPE)"),
    (8, "US", "United States"),
    (14, "APAC", "Asia-Pacific (APNIC)"),
    (23, "NA", "North America"),
    (27, "APAC", "Asia-Pacific (APNIC)"),
    (31, "EU", "Europe (RIPE)"),
    (36, "APAC", "Asia-Pacific (APNIC)"),
    (37, "EU", "Europe (RIPE)"),
    (39, "APAC", "Asia-Pacific (APNIC)"),
    (41, "AF", "Africa (AFRINIC)"),
    (42, "APAC", "Asia-Pacific (APNIC)"),
    (43, "APAC", "Asia-Pacific (APNIC)"),
    (45, "NA", "North America"),
    (46, "EU", "Europe (RIPE)"),
    (49, "IN", "India / Asia-Pacific (APNIC)"),
    (50, "NA", "North America"),
    (58, "APAC", "Asia-Pacific (APNIC)"),
    (59, "IN", "India / Asia-Pacific (APNIC)"),
    (60, "APAC", "Asia-Pacific (APNIC)"),
    (61, "APAC", "Asia-Pacific (APNIC)"),
    (62, "EU", "Europe (RIPE)"),
    (77, "EU", "Europe (RIPE)"),
    (78, "EU", "Europe (RIPE)"),
    (79, "EU", "Europe (RIPE)"),
    (80, "EU", "Europe (RIPE)"),
    (81, "EU", "Europe (RIPE)"),
    (82, "EU", "Europe (RIPE)"),
    (83, "EU", "Europe (RIPE)"),
    (84, "EU", "Europe (RIPE)"),
    (85, "EU", "Europe (RIPE)"),
    (86, "EU", "Europe (RIPE)"),
    (87, "EU", "Europe (RIPE)"),
    (88, "EU", "Europe (RIPE)"),
    (89, "EU", "Europe (RIPE)"),
    (90, "EU", "Europe (RIPE)"),
    (91, "EU", "Europe (RIPE)"),
    (92, "EU", "Europe (RIPE)"),
    (93, "EU", "Europe (RIPE)"),
    (94, "EU", "Europe (RIPE)"),
    (95, "EU", "Europe (RIPE)"),
    (101, "APAC", "Asia-Pacific (APNIC)"),
    (102, "AF", "Africa (AFRINIC)"),
    (103, "IN", "India / Asia-Pacific (APNIC)"),
    (104, "NA", "North America"),
    (105, "AF", "Africa (AFRINIC)"),
    (106, "APAC", "Asia-Pacific (APNIC)"),
    (110, "APAC", "Asia-Pacific (APNIC)"),
    (111, "APAC", "Asia-Pacific (APNIC)"),
    (112, "APAC", "Asia-Pacific (APNIC)"),
    (113, "APAC", "Asia-Pacific (APNIC)"),
    (114, "APAC", "Asia-Pacific (APNIC)"),
    (115, "APAC", "Asia-Pacific (APNIC)"),
    (116, "APAC", "Asia-Pacific (APNIC)"),
    (117, "IN", "India / Asia-Pacific (APNIC)"),
    (118, "APAC", "Asia-Pacific (APNIC)"),
    (119, "APAC", "Asia-Pacific (APNIC)"),
    (120, "APAC", "Asia-Pacific (APNIC)"),
    (121, "APAC", "Asia-Pacific (APNIC)"),
    (122, "IN", "India / Asia-Pacific (APNIC)"),
    (123, "APAC", "Asia-Pacific (APNIC)"),
    (124, "APAC", "Asia-Pacific (APNIC)"),
    (125, "APAC", "Asia-Pacific (APNIC)"),
    (150, "APAC", "Asia-Pacific (APNIC)"),
    (157, "IN", "India / Asia-Pacific (APNIC)"),
    (163, "APAC", "Asia-Pacific (APNIC)"),
    (171, "APAC", "Asia-Pacific (APNIC)"),
    (175, "APAC", "Asia-Pacific (APNIC)"),
    (177, "LATAM", "Latin America (LACNIC)"),
    (180, "APAC", "Asia-Pacific (APNIC)"),
    (182, "IN", "India / Asia-Pacific (APNIC)"),
    (183, "APAC", "Asia-Pacific (APNIC)"),
    (185, "EU", "Europe (RIPE)"),
    (186, "LATAM", "Latin America (LACNIC)"),
    (187, "LATAM", "Latin America (LACNIC)"),
    (189, "LATAM", "Latin America (LACNIC)"),
    (190, "LATAM", "Latin America (LACNIC)"),
    (191, "LATAM", "Latin America (LACNIC)"),
    (193, "EU", "Europe (RIPE)"),
    (194, "EU", "Europe (RIPE)"),
    (195, "EU", "Europe (RIPE)"),
    (196, "AF", "Africa (AFRINIC)"),
    (197, "AF", "Africa (AFRINIC)"),
    (200, "LATAM", "Latin America (LACNIC)"),
    (201, "LATAM", "Latin America (LACNIC)"),
    (202, "APAC", "Asia-Pacific (APNIC)"),
    (203, "APAC", "Asia-Pacific (APNIC)"),
    (210, "APAC", "Asia-Pacific (APNIC)"),
    (211, "APAC", "Asia-Pacific (APNIC)"),
    (212, "EU", "Europe (RIPE)"),
    (213, "EU", "Europe (RIPE)"),
    (217, "EU", "Europe (RIPE)"),
    (218, "APAC", "Asia-Pacific (APNIC)"),
    (219, "APAC", "Asia-Pacific (APNIC)"),
    (220, "APAC", "Asia-Pacific (APNIC)"),
    (221, "APAC", "Asia-Pacific (APNIC)"),
    (222, "APAC", "Asia-Pacific (APNIC)"),
    (223, "APAC", "Asia-Pacific (APNIC)"),
];

pub fn lookup_geo_coarse(ip: Ipv4Addr) -> Option<GeoCoarse> {
    if ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() {
        return Some(GeoCoarse {
            code: "LOCAL".into(),
            label: "Local/private network".into(),
            coarse: true,
            note: "Private address — no public location.".into(),
        });
    }
    let first = ip.octets()[0];
    GEO_COARSE_TABLE
        .iter()
        .find(|(octet, _, _)| *octet == first)
        .map(|(_, code, label)| GeoCoarse {
            code: code.to_string(),
            label: label.to_string(),
            coarse: true,
            note: "Coarse offline estimate from the address block only; can be wrong (VPN, anycast, reallocated blocks).".into(),
        })
}

// =====================================================================
// 30. Bandwidth anomaly detector
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthSample {
    pub unix: u64,
    pub bytes_per_sec_down: u64,
    pub bytes_per_sec_up: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthConfig {
    /// Samples of history used for the rolling median baseline.
    pub baseline_window: usize,
    /// Alert when rate exceeds baseline * multiplier...
    pub multiplier: f64,
    /// ...and also exceeds this absolute floor (bytes/sec), so a jump
    /// from 1 KB/s to 10 KB/s is not an "anomaly".
    pub min_rate_bps: u64,
    /// Consecutive over-threshold samples required (sustained, not a blip).
    pub sustained_samples: usize,
}

impl Default for BandwidthConfig {
    fn default() -> Self {
        BandwidthConfig {
            baseline_window: 20,
            multiplier: 4.0,
            min_rate_bps: 1_000_000,
            sustained_samples: 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthAlert {
    pub start_unix: u64,
    pub end_unix: u64,
    pub peak_total_bps: u64,
    pub baseline_median_bps: u64,
    /// peak / baseline (baseline floored at 1 to avoid div-by-zero).
    pub ratio: f64,
    pub samples: usize,
}

fn median(values: &mut [u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    values[values.len() / 2]
}

/// Detect sustained rate anomalies vs a rolling median baseline.
/// Samples must be in time order. The baseline for sample `i` is the
/// median of the previous `baseline_window` samples (needs at least 3).
pub fn detect_bandwidth_anomalies(
    samples: &[BandwidthSample],
    config: &BandwidthConfig,
) -> Vec<BandwidthAlert> {
    let totals: Vec<u64> = samples
        .iter()
        .map(|s| s.bytes_per_sec_down.saturating_add(s.bytes_per_sec_up))
        .collect();
    let sustained = config.sustained_samples.max(1);
    let mut alerts = Vec::new();
    let mut run_start: Option<usize> = None;
    let mut run_baseline: u64 = 0;

    let finish_run = |alerts: &mut Vec<BandwidthAlert>, start: usize, end_exclusive: usize, baseline: u64| {
        if end_exclusive - start >= sustained {
            let peak = totals[start..end_exclusive].iter().copied().max().unwrap_or(0);
            alerts.push(BandwidthAlert {
                start_unix: samples[start].unix,
                end_unix: samples[end_exclusive - 1].unix,
                peak_total_bps: peak,
                baseline_median_bps: baseline,
                ratio: peak as f64 / baseline.max(1) as f64,
                samples: end_exclusive - start,
            });
        }
    };

    for i in 0..samples.len() {
        let window_start = i.saturating_sub(config.baseline_window.max(1));
        let history = &totals[window_start..i];
        let over = if history.len() >= 3 {
            let baseline = median(&mut history.to_vec());
            let threshold = (baseline as f64 * config.multiplier) as u64;
            if totals[i] > threshold.max(config.min_rate_bps) {
                if run_start.is_none() {
                    run_baseline = baseline;
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        if over {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(start) = run_start.take() {
            finish_run(&mut alerts, start, i, run_baseline);
        }
    }
    if let Some(start) = run_start.take() {
        finish_run(&mut alerts, start, samples.len(), run_baseline);
    }
    alerts
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- 21 DNS shield ----
    #[test]
    fn dns_shield_subdomain_matching_and_exports() {
        let shield = DnsShield::new(["evil.example", "https://ads.tracker.test/path", "not a domain"]);
        assert_eq!(shield.len(), 2);
        assert!(shield.is_blocked("evil.example"));
        assert!(shield.is_blocked("cdn.evil.example"));
        assert!(shield.is_blocked("a.b.evil.example"));
        assert!(!shield.is_blocked("notevil.example"));
        assert!(!shield.is_blocked("evil.example.org"));
        assert_eq!(shield.matched_rule("cdn.evil.example").as_deref(), Some("evil.example"));

        let hosts = hosts_file_export(["b.example", "a.example", "a.example", "junk"], Ipv4Addr::new(0, 0, 0, 0));
        assert!(hosts.contains("0.0.0.0 a.example\n"));
        assert_eq!(hosts.matches("a.example").count(), 1);

        let providers = doh_providers();
        assert!(providers.iter().any(|p| p.name == "Cloudflare" && p.url.contains("dns-query")));
        assert!(providers.len() >= 4);
    }

    // ---- 22 usage ----
    #[test]
    fn per_app_usage_aggregation() {
        let records = vec![
            ConnectionRecord { app: "browser".into(), remote_host: Some("Example.com".into()), bytes_up: 100, bytes_down: 900, started_unix: 10 },
            ConnectionRecord { app: "browser".into(), remote_host: Some("example.com".into()), bytes_up: 50, bytes_down: 50, started_unix: 20 },
            ConnectionRecord { app: "updater".into(), remote_host: Some("cdn.example.net".into()), bytes_up: 10, bytes_down: 5000, started_unix: 15 },
        ];
        let usage = aggregate_per_app(&records);
        assert_eq!(usage[0].app, "updater"); // heaviest first
        assert_eq!(usage[1].app, "browser");
        assert_eq!(usage[1].connections, 2);
        assert_eq!(usage[1].bytes_total, 1100);
        assert_eq!(usage[1].distinct_hosts, 1);
        let hosts = top_hosts(&records, 1);
        assert_eq!(hosts[0].0, "cdn.example.net");
    }

    // ---- 23 tracker ----
    #[test]
    fn tracker_blocker_list_and_rules() {
        assert!(TRACKER_DOMAINS.len() >= 40);
        assert!(is_tracker_domain("www.google-analytics.com"));
        assert!(is_tracker_domain("doubleclick.net"));
        assert!(!is_tracker_domain("example.com"));
        assert!(!is_tracker_domain("notdoubleclick.net"));

        let json = tracker_dnr_rules_json(1000, ["custom-tracker.example"]);
        let rules: serde_json::Value = serde_json::from_str(&json).unwrap();
        let arr = rules.as_array().unwrap();
        assert_eq!(arr.len(), TRACKER_DOMAINS.len() + 1);
        assert_eq!(arr[0]["id"], 1000);
        assert_eq!(arr[0]["action"]["type"], "block");
        assert!(arr.iter().any(|r| r["condition"]["urlFilter"] == "||doubleclick.net^"));

        assert!(tracker_hosts_export().contains("0.0.0.0 doubleclick.net"));
    }

    // ---- 24 VPN leak ----
    #[test]
    fn vpn_leak_analysis() {
        assert_eq!(
            classify_dns_resolver(Ipv4Addr::new(8, 8, 8, 8)),
            DnsResolverKind::KnownPublic("Google".into())
        );
        assert_eq!(classify_dns_resolver(Ipv4Addr::new(192, 168, 1, 1)), DnsResolverKind::PrivateLan);

        let ok = VpnLeakInput {
            vpn_connected: true,
            public_ip: Some("185.10.10.10".into()),
            expected_exit_ips: vec!["185.10.10.10".into()],
            dns_resolvers: vec!["10.8.0.1".into()],
            vpn_dns_ips: vec!["10.8.0.1".into()],
            ..Default::default()
        };
        assert_eq!(assess_vpn_leak(&ok).verdict, VpnVerdict::NoLeakDetected);

        let dns_leak = VpnLeakInput {
            dns_resolvers: vec!["49.45.0.1".into()],
            isp_dns_ips: vec!["49.45.0.1".into()],
            ..ok.clone()
        };
        assert_eq!(assess_vpn_leak(&dns_leak).verdict, VpnVerdict::Leak);

        let ip_leak = VpnLeakInput {
            public_ip: Some("49.37.1.2".into()),
            ..ok.clone()
        };
        assert_eq!(assess_vpn_leak(&ip_leak).verdict, VpnVerdict::Leak);

        let v6_leak = VpnLeakInput {
            public_ipv6: Some("2401:4900::1".into()),
            vpn_supports_ipv6: false,
            ..ok.clone()
        };
        assert_eq!(assess_vpn_leak(&v6_leak).verdict, VpnVerdict::Leak);

        let off = VpnLeakInput::default();
        assert_eq!(assess_vpn_leak(&off).verdict, VpnVerdict::NotConnected);
    }

    // ---- 25 router ----
    #[test]
    fn router_gateway_parsers_and_port_classification() {
        let ipconfig = "Ethernet adapter Ethernet:\n   IPv4 Address. . . . . . . . . . . : 192.168.1.5\n   Default Gateway . . . . . . . . . : 192.168.1.1\n";
        assert_eq!(parse_default_gateways(ipconfig), vec![Ipv4Addr::new(192, 168, 1, 1)]);

        let route_print = "  0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.5     25\n";
        assert_eq!(parse_default_gateways(route_print), vec![Ipv4Addr::new(192, 168, 0, 1)]);

        let ip_route = "default via 10.0.0.1 dev wlan0 proto dhcp metric 600\n10.0.0.0/24 dev wlan0 scope link\n";
        assert_eq!(parse_default_gateways(ip_route), vec![Ipv4Addr::new(10, 0, 0, 1)]);

        let route_n = "0.0.0.0         172.16.0.1      0.0.0.0         UG    0 0        0 wlan0\n";
        assert_eq!(parse_default_gateways(route_n), vec![Ipv4Addr::new(172, 16, 0, 1)]);

        let netstat = "default            192.168.1.1        UGScg                 en0\n";
        assert_eq!(parse_default_gateways(netstat), vec![Ipv4Addr::new(192, 168, 1, 1)]);

        assert!(router_admin_urls(Ipv4Addr::new(192, 168, 1, 1))[0].contains("192.168.1.1"));
        assert!(classify_router_port(7547).wan_severity >= 80.0);
        assert!(classify_router_port(23).service.contains("Telnet")); // via exposure table
        assert!(classify_router_port(12345).wan_severity < 50.0);
        assert!(router_check_guide().iter().any(|s| s.contains("does not scan")));
    }

    // ---- 26 public Wi-Fi trigger ----
    #[test]
    fn public_wifi_trigger_logic() {
        let cafe = PublicWifiContext {
            ssid: Some("Cafe Free WiFi".into()),
            security: WifiSecurity::Open,
            is_known_network: false,
            captive_portal_suspected: true,
            vpn_active: false,
            sharing_enabled: true,
        };
        let t = assess_public_wifi_trigger(Some("HomeNet"), &cafe);
        assert!(t.should_warn);
        assert_eq!(t.level, GuardLevel::Danger);
        assert!(t.reasons.len() >= 2);

        let home = PublicWifiContext {
            ssid: Some("HomeNet".into()),
            security: WifiSecurity::Wpa2,
            is_known_network: true,
            captive_portal_suspected: false,
            vpn_active: false,
            sharing_enabled: true,
        };
        assert!(!assess_public_wifi_trigger(None, &home).should_warn);
    }

    // ---- 27 Bluetooth ----
    #[test]
    fn bluetooth_parsers_all_os() {
        let linux = "Device AA:BB:CC:DD:EE:FF My Headphones\nDevice 11:22:33:44:55:66 Keyboard\n";
        let devs = parse_bluetooth_linux(linux);
        assert_eq!(devs.len(), 2);
        assert_eq!(devs[0].name, "My Headphones");
        assert_eq!(devs[0].address, "AA:BB:CC:DD:EE:FF");

        let mac = "Bluetooth:\n\n    Connected:\n\n        AirPods Pro:\n            Address: AA-BB-CC-DD-EE-FF\n            Connected: Yes\n";
        let devs = parse_bluetooth_macos(mac);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].name, "AirPods Pro");
        assert_eq!(devs[0].address, "AA:BB:CC:DD:EE:FF");
        assert_eq!(devs[0].connected, Some(true));

        let blueutil = "address: aa-bb-cc-dd-ee-ff, connected (master, 0 dBm), paired, name: \"Mouse\"\n";
        let devs = parse_bluetooth_macos(blueutil);
        assert_eq!(devs[0].name, "Mouse");

        let win = "Status  Class     FriendlyName\nOK      Bluetooth BTHENUM\\Dev_AABBCCDDEEFF\\7&x | My Headphones\n";
        let devs = parse_bluetooth_windows(win);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].address, "AA:BB:CC:DD:EE:FF");
        assert!(devs[0].name.contains("Headphones"));
    }

    // ---- 28 hotspot ----
    #[test]
    fn hotspot_client_parsers() {
        let netsh = "    Number of clients             : 2\n        00:11:22:33:44:55        Authenticated\n        AA:BB:CC:DD:EE:FF        Authenticated\n";
        assert_eq!(parse_netsh_hostednetwork(netsh).len(), 2);

        let iw = "Station 00:11:22:33:44:55 (on wlan0)\n\tinactive time:\t100 ms\n\tsignal:\t\t-45 dBm\n";
        let clients = parse_iw_station_dump(iw);
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].signal_dbm, Some(-45));

        let leases = "00:11:22:33:44:55 192.168.137.10 phone-of-rahul\n";
        let clients = parse_nmcli_hotspot_clients(leases);
        assert_eq!(clients[0].ip.as_deref(), Some("192.168.137.10"));
        assert_eq!(clients[0].hostname.as_deref(), Some("phone-of-rahul"));
    }

    // ---- 29 geo ----
    #[test]
    fn geo_coarse_lookup() {
        let india = lookup_geo_coarse(Ipv4Addr::new(49, 37, 10, 20)).unwrap();
        assert_eq!(india.code, "IN");
        assert!(india.coarse);
        let local = lookup_geo_coarse(Ipv4Addr::new(192, 168, 1, 5)).unwrap();
        assert_eq!(local.code, "LOCAL");
        let eu = lookup_geo_coarse(Ipv4Addr::new(185, 60, 10, 1)).unwrap();
        assert_eq!(eu.code, "EU");
    }

    // ---- 30 bandwidth ----
    #[test]
    fn bandwidth_anomaly_detection() {
        let mut samples: Vec<BandwidthSample> = (0..10)
            .map(|i| BandwidthSample {
                unix: i * 10,
                bytes_per_sec_down: 100_000,
                bytes_per_sec_up: 10_000,
            })
            .collect();
        // Sustained 50x spike.
        for i in 10..14 {
            samples.push(BandwidthSample {
                unix: i * 10,
                bytes_per_sec_down: 5_000_000,
                bytes_per_sec_up: 500_000,
            });
        }
        samples.push(BandwidthSample {
            unix: 140,
            bytes_per_sec_down: 100_000,
            bytes_per_sec_up: 10_000,
        });
        let alerts = detect_bandwidth_anomalies(&samples, &BandwidthConfig::default());
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].ratio > 10.0);
        assert_eq!(alerts[0].samples, 4);

        // Flat traffic: no alert. Single blip: no alert (sustained=3).
        let flat: Vec<_> = (0..15)
            .map(|i| BandwidthSample { unix: i, bytes_per_sec_down: 100_000, bytes_per_sec_up: 0 })
            .collect();
        assert!(detect_bandwidth_anomalies(&flat, &BandwidthConfig::default()).is_empty());
    }
}
