//! SurakshaAI Agent 4 — Web & Scam.
//!
//! Produces `suraksha_core::Signal`s for the Brain; never decides alone and
//! never auto-deletes/blocks by itself.
//!
//! Honesty rules:
//! - API keys come ONLY from environment variables (see [`WebConfig`]).
//!   No key is hardcoded, logged, or put in a subprocess argv. Missing key
//!   => [`WebError::NotConfigured`], never a fake "safe" verdict.
//! - Every provider parser is a pure function, fixture-tested offline.
//!   Network lives only in `fetch_*` / `check_ssl_openssl`, which tests
//!   never invoke (except to assert the NotConfigured path short-circuits).
//! - HTTP/TLS is delegated to system `curl` / `openssl s_client` instead of
//!   a Rust TLS stack, to keep builds light. If they are absent, fetch_*
//!   returns [`WebError::Http`] saying so.

use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::process::{Command, Stdio};

use serde::Serialize;
use suraksha_core::{AgentId, Signal, TargetKind};

fn sig(kind: &str, severity: f64, confidence: f64, evidence: String, target: Option<&str>) -> Signal {
    Signal {
        agent: AgentId::Web,
        kind: kind.to_string(),
        severity,
        confidence,
        evidence,
        target: target.map(str::to_string),
        target_kind: Some(TargetKind::Web),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebError {
    /// Provider has no API key configured (env var unset/empty).
    NotConfigured(&'static str),
    Parse(String),
    Http(String),
    /// Caller should wait this many seconds before retrying.
    RateLimited { retry_after_secs: u64 },
}

impl fmt::Display for WebError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebError::NotConfigured(p) => write!(f, "{p} is not configured (API key env var unset)"),
            WebError::Parse(m) => write!(f, "could not parse provider response: {m}"),
            WebError::Http(m) => write!(f, "request failed: {m}"),
            WebError::RateLimited { retry_after_secs } => {
                write!(f, "rate limited; retry after {retry_after_secs}s")
            }
        }
    }
}
impl std::error::Error for WebError {}

// ---------------------------------------------------------------- config

/// Provider API keys, read from the environment only:
/// `SURAKSHA_GSB_API_KEY`, `SURAKSHA_VT_API_KEY`, `SURAKSHA_HIBP_API_KEY`.
/// (HIBP Pwned Passwords range lookup and RDAP need no key.)
#[derive(Clone, Default)]
pub struct WebConfig {
    gsb_api_key: Option<String>,
    vt_api_key: Option<String>,
    hibp_api_key: Option<String>,
}

// Manual Debug: keys must never reach logs.
impl fmt::Debug for WebConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = |k: &Option<String>| if k.is_some() { "<set>" } else { "<unset>" };
        f.debug_struct("WebConfig")
            .field("gsb_api_key", &mark(&self.gsb_api_key))
            .field("vt_api_key", &mark(&self.vt_api_key))
            .field("hibp_api_key", &mark(&self.hibp_api_key))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub provider: &'static str,
    pub configured: bool,
    pub env_var: &'static str,
}

impl WebConfig {
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Testable constructor: any lookup fn (env, map, ...). Empty = unset.
    pub fn from_lookup<F: Fn(&str) -> Option<String>>(get: F) -> Self {
        let clean = |name: &str| get(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        WebConfig {
            gsb_api_key: clean("SURAKSHA_GSB_API_KEY"),
            vt_api_key: clean("SURAKSHA_VT_API_KEY"),
            hibp_api_key: clean("SURAKSHA_HIBP_API_KEY"),
        }
    }

    pub fn status(&self) -> Vec<ProviderStatus> {
        vec![
            ProviderStatus { provider: "google_safe_browsing", configured: self.gsb_api_key.is_some(), env_var: "SURAKSHA_GSB_API_KEY" },
            ProviderStatus { provider: "virustotal", configured: self.vt_api_key.is_some(), env_var: "SURAKSHA_VT_API_KEY" },
            ProviderStatus { provider: "hibp_account_breach", configured: self.hibp_api_key.is_some(), env_var: "SURAKSHA_HIBP_API_KEY" },
            // Keyless providers are always "configured".
            ProviderStatus { provider: "hibp_pwned_passwords", configured: true, env_var: "" },
            ProviderStatus { provider: "rdap_domain_age", configured: true, env_var: "" },
        ]
    }

    fn require<'a>(&'a self, key: &'a Option<String>, provider: &'static str) -> Result<&'a str, WebError> {
        key.as_deref().ok_or(WebError::NotConfigured(provider))
    }
}

// ------------------------------------------------- curl transport (fetch only)

fn curl_config_escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ")
}

/// Run curl with a config on stdin (`-K -`) so URLs/headers carrying API
/// keys never appear in the process list. Returns response body on HTTP 2xx.
fn run_curl(config_lines: &[String]) -> Result<String, WebError> {
    let mut child = Command::new("curl")
        .args(["-sS", "--max-time", "15", "-w", "\n%{http_code}", "-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| WebError::Http(format!("could not run system curl ({e}); install curl or check manually")))?;
    {
        let stdin = child.stdin.as_mut().expect("piped stdin");
        for line in config_lines {
            writeln!(stdin, "{line}").map_err(|e| WebError::Http(e.to_string()))?;
        }
    }
    let out = child.wait_with_output().map_err(|e| WebError::Http(e.to_string()))?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = match text.rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim().parse::<u32>().unwrap_or(0)),
        None => (text, 0),
    };
    if code == 429 {
        return Err(WebError::RateLimited { retry_after_secs: 60 });
    }
    if !(200..300).contains(&code) {
        // Body may echo the request target but never our key headers; keep it short.
        let snippet: String = body.chars().take(200).collect();
        return Err(WebError::Http(format!("HTTP {code}: {snippet}")));
    }
    Ok(body)
}

fn curl_get(url: &str, headers: &[(&str, &str)]) -> Result<String, WebError> {
    let mut lines = vec![format!("url = \"{}\"", curl_config_escape(url))];
    for (k, v) in headers {
        lines.push(format!("header = \"{}: {}\"", k, curl_config_escape(v)));
    }
    run_curl(&lines)
}

// ------------------------------------------------------- Google Safe Browsing v4

/// Build a `threatMatches:find` request body for the given URLs.
pub fn build_gsb_request(urls: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "client": { "clientId": "suraksha-ai", "clientVersion": env!("CARGO_PKG_VERSION") },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": urls.iter().map(|u| serde_json::json!({ "url": u })).collect::<Vec<_>>()
        }
    })
}

/// Parse a `threatMatches:find` response. `{}` (no matches) => no signals.
/// That means "not on Google's lists", NOT "proven safe" — callers must
/// still combine with local rules.
pub fn parse_gsb_response(json: &str) -> Result<Vec<Signal>, WebError> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| WebError::Parse(e.to_string()))?;
    let mut signals = Vec::new();
    if let Some(matches) = v.get("matches").and_then(|m| m.as_array()) {
        for m in matches {
            let threat = m.get("threatType").and_then(|t| t.as_str()).unwrap_or("UNKNOWN");
            let url = m.pointer("/threat/url").and_then(|u| u.as_str()).unwrap_or("");
            signals.push(sig(
                &format!("gsb_{}", threat.to_lowercase()),
                95.0,
                0.95,
                format!("Google Safe Browsing ne is link ko {threat} list me rakha hai — mat kholo."),
                Some(url),
            ));
        }
    }
    Ok(signals)
}

pub fn fetch_gsb(config: &WebConfig, url: &str) -> Result<Vec<Signal>, WebError> {
    let key = config.require(&config.gsb_api_key, "google_safe_browsing")?;
    let body = build_gsb_request(&[url]).to_string();
    let lines = vec![
        format!(
            "url = \"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={}\"",
            curl_config_escape(key)
        ),
        "request = \"POST\"".to_string(),
        "header = \"Content-Type: application/json\"".to_string(),
        format!("data = \"{}\"", curl_config_escape(&body)),
    ];
    parse_gsb_response(&run_curl(&lines)?)
}

// ------------------------------------------------------------- VirusTotal v3

#[derive(Debug, Clone, Serialize)]
pub struct VtVerdict {
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    pub signals: Vec<Signal>,
}

/// Parse `GET /api/v3/files/{hash}` response (`data.attributes.last_analysis_stats`).
pub fn parse_vt_file_report(json: &str, hash: &str) -> Result<VtVerdict, WebError> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| WebError::Parse(e.to_string()))?;
    let stats = v
        .pointer("/data/attributes/last_analysis_stats")
        .ok_or_else(|| WebError::Parse("missing data.attributes.last_analysis_stats".into()))?;
    let n = |k: &str| stats.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let (malicious, suspicious, harmless, undetected) =
        (n("malicious"), n("suspicious"), n("harmless"), n("undetected"));
    let mut signals = Vec::new();
    if malicious > 0 {
        signals.push(sig(
            "vt_malicious",
            (70.0 + (malicious as f64) * 5.0).min(98.0),
            0.9,
            format!("VirusTotal par {malicious} engine(s) ne is file ko malicious kaha hai."),
            Some(hash),
        ));
    } else if suspicious > 0 {
        signals.push(sig(
            "vt_suspicious",
            55.0,
            0.7,
            format!("VirusTotal par {suspicious} engine(s) ko ye file suspicious lagi."),
            Some(hash),
        ));
    }
    Ok(VtVerdict { malicious, suspicious, harmless, undetected, signals })
}

pub fn is_valid_hash(hash: &str) -> bool {
    matches!(hash.len(), 32 | 40 | 64) && hash.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn fetch_vt_file(config: &WebConfig, hash: &str) -> Result<VtVerdict, WebError> {
    let key = config.require(&config.vt_api_key, "virustotal")?;
    if !is_valid_hash(hash) {
        return Err(WebError::Parse("hash must be MD5/SHA-1/SHA-256 hex".into()));
    }
    let body = curl_get(
        &format!("https://www.virustotal.com/api/v3/files/{}", hash.to_lowercase()),
        &[("x-apikey", key), ("accept", "application/json")],
    )?;
    parse_vt_file_report(&body, hash)
}

// ------------------------------------------------------------------- HIBP

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Breach {
    pub name: String,
    pub domain: String,
    pub breach_date: String,
    pub pwned_count: u64,
    pub data_classes: Vec<String>,
}

/// Parse HIBP `GET /api/v3/breachedaccount/{account}` (needs API key).
pub fn parse_hibp_breaches(json: &str) -> Result<Vec<Breach>, WebError> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| WebError::Parse(e.to_string()))?;
    let arr = v.as_array().ok_or_else(|| WebError::Parse("expected breach array".into()))?;
    Ok(arr
        .iter()
        .map(|b| Breach {
            name: b.get("Name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            domain: b.get("Domain").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            breach_date: b.get("BreachDate").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            pwned_count: b.get("PwnCount").and_then(|x| x.as_u64()).unwrap_or(0),
            data_classes: b
                .get("DataClasses")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default(),
        })
        .collect())
}

pub fn hibp_breach_signals(breaches: &[Breach]) -> Vec<Signal> {
    if breaches.is_empty() {
        return Vec::new();
    }
    let names: Vec<&str> = breaches.iter().take(5).map(|b| b.name.as_str()).collect();
    vec![sig(
        "hibp_breach",
        60.0,
        0.9,
        format!(
            "Ye email {} data breach(es) me mila hai ({}). Wahi password har jagah hai to turant badlo, 2FA on karo.",
            breaches.len(),
            names.join(", ")
        ),
        None,
    )]
}

/// SHA-1 hex (uppercase) — implemented locally so the pwned-password check
/// needs no crypto crate. Only the first 5 chars ever leave the device.
pub fn sha1_hex_upper(input: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h.iter().map(|x| format!("{x:08X}")).collect()
}

/// k-anonymity split: (5-char prefix to send, 35-char suffix kept local).
pub fn pwned_password_prefix(password: &str) -> (String, String) {
    let hash = sha1_hex_upper(password.as_bytes());
    (hash[..5].to_string(), hash[5..].to_string())
}

/// Parse a Pwned Passwords range response (`SUFFIX:count` lines).
/// Returns the breach count for our suffix, if present.
pub fn parse_pwned_password_range(body: &str, suffix: &str) -> Option<u64> {
    let suffix = suffix.to_uppercase();
    for line in body.lines() {
        if let Some((s, count)) = line.trim().split_once(':') {
            if s.eq_ignore_ascii_case(&suffix) {
                return count.trim().parse::<u64>().ok();
            }
        }
    }
    None
}

pub fn pwned_password_signal(count: u64) -> Signal {
    sig(
        "pwned_password",
        80.0,
        0.95,
        format!("Ye password pehle {count} baar data breaches me aa chuka hai — ise kahin mat use karo, naya rakho."),
        None,
    )
}

/// Keyless: sends only the 5-char SHA-1 prefix (k-anonymity).
pub fn fetch_pwned_password_count(password: &str) -> Result<Option<u64>, WebError> {
    let (prefix, suffix) = pwned_password_prefix(password);
    let body = curl_get(
        &format!("https://api.pwnedpasswords.com/range/{prefix}"),
        &[("Add-Padding", "true"), ("User-Agent", "SurakshaAI")],
    )?;
    Ok(parse_pwned_password_range(&body, &suffix))
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn fetch_hibp_account(config: &WebConfig, account: &str) -> Result<Vec<Breach>, WebError> {
    let key = config.require(&config.hibp_api_key, "hibp_account_breach")?;
    let body = curl_get(
        &format!(
            "https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=false",
            url_encode(account)
        ),
        &[("hibp-api-key", key), ("User-Agent", "SurakshaAI")],
    )?;
    parse_hibp_breaches(&body)
}

// ------------------------------------------------------- rate-limit cache

/// TTL cache + minimum-interval + exponential-backoff gate for provider
/// calls. All times are caller-supplied unix seconds, so tests use a fake
/// clock and never sleep.
pub struct RateLimitCache<V: Clone> {
    entries: HashMap<String, (V, u64)>,
    ttl_secs: u64,
    min_interval_secs: u64,
    last_fetch_at: Option<u64>,
    backoff_until: u64,
    consecutive_failures: u32,
}

impl<V: Clone> RateLimitCache<V> {
    pub fn new(ttl_secs: u64, min_interval_secs: u64) -> Self {
        RateLimitCache {
            entries: HashMap::new(),
            ttl_secs,
            min_interval_secs,
            last_fetch_at: None,
            backoff_until: 0,
            consecutive_failures: 0,
        }
    }

    pub fn get(&self, key: &str, now: u64) -> Option<V> {
        self.entries.get(key).and_then(|(v, stored_at)| {
            if now.saturating_sub(*stored_at) < self.ttl_secs {
                Some(v.clone())
            } else {
                None
            }
        })
    }

    pub fn put(&mut self, key: impl Into<String>, value: V, now: u64) {
        self.entries.insert(key.into(), (value, now));
    }

    /// Ok(()) if a fetch may start now; Err(retry_after_secs) otherwise.
    pub fn may_fetch(&self, now: u64) -> Result<(), u64> {
        if now < self.backoff_until {
            return Err(self.backoff_until - now);
        }
        if let Some(last) = self.last_fetch_at {
            let next = last + self.min_interval_secs;
            if now < next {
                return Err(next - now);
            }
        }
        Ok(())
    }

    pub fn record_fetch(&mut self, now: u64) {
        self.last_fetch_at = Some(now);
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.backoff_until = 0;
    }

    /// Exponential backoff: 2, 4, 8, ... capped at 3600s. Returns the delay.
    pub fn record_failure(&mut self, now: u64) -> u64 {
        self.consecutive_failures += 1;
        let delay = (1u64 << self.consecutive_failures.min(12)).min(3600);
        self.backoff_until = now + delay;
        delay
    }
}

// ------------------------------------------------------------- date helpers

/// Days since unix epoch for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn unix_from_civil(y: i64, mo: u32, d: u32, h: i64, mi: i64, s: i64) -> i64 {
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s
}

/// Parse ISO-8601 like `2024-01-15T10:30:00Z` / `...+05:30` / date-only.
pub fn parse_iso8601(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = match s.split_once(['T', ' ']) {
        Some((d, r)) => (d, Some(r)),
        None => (s, None),
    };
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let mo: u32 = dp.next()?.parse().ok()?;
    let d: u32 = dp.next()?.parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    let Some(rest) = rest else {
        return Some(unix_from_civil(y, mo, d, 0, 0, 0));
    };
    let (time, offset_secs) = if let Some(t) = rest.strip_suffix('Z') {
        (t, 0i64)
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        let (t, off) = rest.split_at(idx);
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let mut op = off[1..].split(':');
        let oh: i64 = op.next()?.parse().ok()?;
        let om: i64 = op.next().unwrap_or("0").parse().ok()?;
        (t, sign * (oh * 3600 + om * 60))
    } else {
        (rest, 0)
    };
    let mut tp = time.split(':');
    let h: i64 = tp.next()?.parse().ok()?;
    let mi: i64 = tp.next().unwrap_or("0").parse().ok()?;
    let sec: i64 = tp.next().unwrap_or("0").split('.').next()?.parse().ok()?;
    Some(unix_from_civil(y, mo, d, h, mi, sec) - offset_secs)
}

/// Parse openssl dates like `Jan 15 12:00:00 2027 GMT` (extra spaces ok).
pub fn parse_openssl_date(s: &str) -> Option<i64> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let month = match parts[0] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4, "May" => 5, "Jun" => 6,
        "Jul" => 7, "Aug" => 8, "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    let mut tp = parts[2].split(':');
    let h: i64 = tp.next()?.parse().ok()?;
    let mi: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.parse().ok()?;
    let year: i64 = parts[3].parse().ok()?;
    Some(unix_from_civil(year, month, day, h, mi, sec))
}

// ------------------------------------------------------------ RDAP domain age

#[derive(Debug, Clone, Serialize)]
pub struct RdapInfo {
    pub registered_unix: i64,
    pub age_days: i64,
    pub signals: Vec<Signal>,
}

/// Parse an RDAP domain response; age from the `registration` event.
/// A brand-new domain (<30 days) is a classic scam-site tell.
pub fn parse_rdap_domain(json: &str, domain: &str, now_unix: i64) -> Result<Option<RdapInfo>, WebError> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| WebError::Parse(e.to_string()))?;
    let Some(events) = v.get("events").and_then(|e| e.as_array()) else {
        return Ok(None);
    };
    for ev in events {
        if ev.get("eventAction").and_then(|a| a.as_str()) == Some("registration") {
            let Some(date) = ev.get("eventDate").and_then(|d| d.as_str()) else {
                return Ok(None);
            };
            let Some(registered_unix) = parse_iso8601(date) else {
                return Err(WebError::Parse(format!("unparseable RDAP eventDate: {date}")));
            };
            let age_days = (now_unix - registered_unix) / 86400;
            let mut signals = Vec::new();
            if age_days < 30 {
                signals.push(sig(
                    "domain_young",
                    if age_days < 7 { 75.0 } else { 60.0 },
                    0.7,
                    format!("Ye domain sirf {age_days} din pehle bana hai — nakli/scam sites aksar naye domain par hoti hain."),
                    Some(domain),
                ));
            }
            return Ok(Some(RdapInfo { registered_unix, age_days, signals }));
        }
    }
    Ok(None)
}

/// Keyless RDAP lookup via rdap.org bootstrap.
pub fn fetch_rdap(domain: &str, now_unix: i64) -> Result<Option<RdapInfo>, WebError> {
    let body = curl_get(&format!("https://rdap.org/domain/{}", url_encode(domain)), &[("Accept", "application/rdap+json")])?;
    parse_rdap_domain(&body, domain, now_unix)
}

// ----------------------------------------------------------------- SSL check

#[derive(Debug, Clone, Serialize)]
pub struct SslInfo {
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub not_after_unix: Option<i64>,
    pub days_left: Option<i64>,
    pub verify_ok: Option<bool>,
    pub signals: Vec<Signal>,
}

/// Parse `openssl s_client -connect host:443 -servername host` output
/// (accepts both `Not After :` long form and `notAfter=` short form).
/// We shell out to openssl rather than bundling a TLS stack; expiry/issuer
/// parsing is what matters here, and it is fixture-tested.
pub fn parse_openssl_s_client(text: &str, host: &str, now_unix: i64) -> SslInfo {
    let mut issuer = None;
    let mut subject = None;
    let mut not_after_unix = None;
    let mut verify_ok = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("issuer=").or_else(|| line.strip_prefix("Issuer:")) {
            issuer = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("subject=").or_else(|| line.strip_prefix("Subject:")) {
            subject = Some(v.trim().to_string());
        } else if let Some(v) = line
            .strip_prefix("notAfter=")
            .or_else(|| line.strip_prefix("Not After :"))
            .or_else(|| line.strip_prefix("Not After:"))
        {
            not_after_unix = parse_openssl_date(v.trim());
        } else if line.starts_with("Verify return code:") {
            verify_ok = Some(line.contains("Verify return code: 0"));
        }
    }
    let days_left = not_after_unix.map(|t| (t - now_unix) / 86400);
    let mut signals = Vec::new();
    match days_left {
        Some(d) if d < 0 => signals.push(sig(
            "ssl_expired", 85.0, 0.9,
            "Website ka SSL certificate expire ho chuka hai — password/OTP bilkul mat dalo.".into(),
            Some(host),
        )),
        Some(d) if d < 14 => signals.push(sig(
            "ssl_expiring_soon", 50.0, 0.7,
            format!("Website ka SSL certificate {d} din me expire hone wala hai — site ki dekhbhal kam lagti hai."),
            Some(host),
        )),
        _ => {}
    }
    if verify_ok == Some(false) {
        signals.push(sig(
            "ssl_verify_failed", 75.0, 0.85,
            "SSL certificate verify nahi ho raha — beech me koi nakli site ho sakti hai.".into(),
            Some(host),
        ));
    }
    SslInfo { issuer, subject, not_after_unix, days_left, verify_ok, signals }
}

/// Live check via system openssl. Note: std has no subprocess timeout;
/// openssl's own connect timeout applies. Tests never call this.
pub fn check_ssl_openssl(host: &str, port: u16, now_unix: i64) -> Result<SslInfo, WebError> {
    let mut child = Command::new("openssl")
        .args(["s_client", "-connect", &format!("{host}:{port}"), "-servername", host])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| WebError::Http(format!("could not run system openssl ({e})")))?;
    drop(child.stdin.take()); // immediate EOF so s_client exits after handshake
    let out = child.wait_with_output().map_err(|e| WebError::Http(e.to_string()))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(parse_openssl_s_client(&text, host, now_unix))
}

// ------------------------------------------------- look-alike domain (TS mirror)

const BRANDS: &[(&str, &[&str])] = &[
    ("sbi", &["sbi.co.in", "onlinesbi.sbi"]),
    ("hdfc", &["hdfcbank.com"]),
    ("icici", &["icicibank.com"]),
    ("axis", &["axisbank.com"]),
    ("paytm", &["paytm.com"]),
    ("phonepe", &["phonepe.com"]),
    ("gpay", &["pay.google.com", "google.com"]),
    ("amazon", &["amazon.in", "amazon.com"]),
    ("flipkart", &["flipkart.com"]),
    ("irctc", &["irctc.co.in"]),
    ("uidai", &["uidai.gov.in"]),
    ("aadhaar", &["uidai.gov.in"]),
];

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u32>().map(|n| n <= 255).unwrap_or(false))
}

/// Local URL heuristics — Rust mirror of `checkUrl` in src/lib/risk.ts.
/// Keep brand list / severities in sync. Not a Safe Browsing verdict.
pub fn check_url_local(raw: &str) -> Vec<Signal> {
    let raw = raw.trim();
    let mut signals = Vec::new();
    let Some((scheme, rest)) = raw.split_once("://") else {
        signals.push(sig("invalid_url", 40.0, 0.6, "Ye sahi web address nahi lag raha.".into(), Some(raw)));
        return signals;
    };
    let scheme = scheme.to_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // '@' trick: real host is after the last '@'.
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = hostport
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(hostport)
        .trim_matches(['[', ']'])
        .to_lowercase();
    if host.is_empty() {
        signals.push(sig("invalid_url", 40.0, 0.6, "Ye sahi web address nahi lag raha.".into(), Some(raw)));
        return signals;
    }
    if scheme != "https" {
        signals.push(sig("no_https", 45.0, 0.8, "Website HTTPS (taala 🔒) par nahi hai — password/OTP mat dalo.".into(), Some(raw)));
    }
    if is_ipv4(&host) {
        signals.push(sig("ip_host", 70.0, 0.85, "Website ka naam nahi, seedha IP number hai — bank/company aise link nahi bhejti.".into(), Some(raw)));
    }
    if host.contains("xn--") {
        signals.push(sig("punycode", 70.0, 0.85, "Domain me chhupa hua nakli akshar (punycode) hai — asli site jaisa dikhne ki koshish.".into(), Some(raw)));
    }
    if userinfo.map(|u| !u.is_empty()).unwrap_or(false) {
        signals.push(sig("at_trick", 75.0, 0.9, "Link me '@' wala trick hai — asli website '@' ke baad wali hai.".into(), Some(raw)));
    }
    for (brand, official) in BRANDS {
        if host.contains(brand)
            && !official.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
        {
            signals.push(sig(
                "lookalike_brand", 85.0, 0.9,
                format!("Domain me '{brand}' naam hai lekin ye uski official website nahi lagti — nakli (look-alike) site ho sakti hai."),
                Some(raw),
            ));
            break;
        }
    }
    if host.matches('-').count() >= 3 {
        signals.push(sig("many_hyphens", 35.0, 0.6, "Domain me bahut saare '-' hain — nakli sites me ye aam hai.".into(), Some(raw)));
    }
    signals
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(signals: &[Signal]) -> Vec<&str> {
        signals.iter().map(|s| s.kind.as_str()).collect()
    }

    // ---- config
    #[test]
    fn config_from_lookup_and_redacted_debug() {
        let cfg = WebConfig::from_lookup(|name| match name {
            "SURAKSHA_GSB_API_KEY" => Some(" secret-gsb ".into()),
            "SURAKSHA_VT_API_KEY" => Some("   ".into()), // blank = unset
            _ => None,
        });
        let status = cfg.status();
        assert!(status.iter().find(|s| s.provider == "google_safe_browsing").unwrap().configured);
        assert!(!status.iter().find(|s| s.provider == "virustotal").unwrap().configured);
        assert!(status.iter().find(|s| s.provider == "hibp_pwned_passwords").unwrap().configured);
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-gsb"), "key leaked in Debug: {dbg}");
        assert!(dbg.contains("<set>"));
    }

    #[test]
    fn fetch_without_key_is_not_configured_not_safe() {
        let cfg = WebConfig::default();
        assert!(matches!(fetch_gsb(&cfg, "https://example.com"), Err(WebError::NotConfigured("google_safe_browsing"))));
        assert!(matches!(fetch_vt_file(&cfg, &"a".repeat(64)), Err(WebError::NotConfigured("virustotal"))));
        assert!(matches!(fetch_hibp_account(&cfg, "a@b.com"), Err(WebError::NotConfigured("hibp_account_breach"))));
    }

    // ---- GSB
    #[test]
    fn gsb_request_builder_shape() {
        let req = build_gsb_request(&["https://bad.example/x", "https://ok.example"]);
        let info = &req["threatInfo"];
        assert_eq!(info["threatEntryTypes"][0], "URL");
        assert_eq!(info["threatEntries"][0]["url"], "https://bad.example/x");
        assert_eq!(info["threatEntries"].as_array().unwrap().len(), 2);
        assert!(info["threatTypes"].as_array().unwrap().iter().any(|t| t == "SOCIAL_ENGINEERING"));
    }

    #[test]
    fn gsb_response_match_and_empty() {
        let fixture = r#"{"matches":[{"threatType":"SOCIAL_ENGINEERING","platformType":"ANY_PLATFORM","threat":{"url":"https://sbi-kyc.example/login"},"cacheDuration":"300s"}]}"#;
        let s = parse_gsb_response(fixture).unwrap();
        assert_eq!(kinds(&s), ["gsb_social_engineering"]);
        assert_eq!(s[0].severity, 95.0);
        assert_eq!(s[0].target.as_deref(), Some("https://sbi-kyc.example/login"));
        assert!(parse_gsb_response("{}").unwrap().is_empty());
        assert!(parse_gsb_response("not json").is_err());
    }

    // ---- VirusTotal
    #[test]
    fn vt_report_malicious_suspicious_clean() {
        let hash = "a".repeat(64);
        let bad = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":1,"harmless":50,"undetected":7}}}}"#;
        let v = parse_vt_file_report(bad, &hash).unwrap();
        assert_eq!((v.malicious, v.suspicious), (12, 1));
        assert_eq!(kinds(&v.signals), ["vt_malicious"]);
        let clean = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":60,"undetected":10}}}}"#;
        assert!(parse_vt_file_report(clean, &hash).unwrap().signals.is_empty());
        let susp = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":2}}}}"#;
        assert_eq!(kinds(&parse_vt_file_report(susp, &hash).unwrap().signals), ["vt_suspicious"]);
        assert!(parse_vt_file_report("{}", &hash).is_err());
    }

    #[test]
    fn hash_validation() {
        assert!(is_valid_hash(&"0123456789abcdef".repeat(2)));
        assert!(is_valid_hash(&"A".repeat(64)));
        assert!(!is_valid_hash("xyz"));
        assert!(!is_valid_hash(&"g".repeat(32)));
    }

    // ---- HIBP
    #[test]
    fn hibp_breaches_parse_and_signal() {
        let fixture = r#"[{"Name":"ExampleBreach","Domain":"example.com","BreachDate":"2023-05-01","PwnCount":123456,"DataClasses":["Email addresses","Passwords"]}]"#;
        let b = parse_hibp_breaches(fixture).unwrap();
        assert_eq!(b[0].name, "ExampleBreach");
        assert_eq!(b[0].pwned_count, 123456);
        assert_eq!(b[0].data_classes.len(), 2);
        assert_eq!(kinds(&hibp_breach_signals(&b)), ["hibp_breach"]);
        assert!(hibp_breach_signals(&[]).is_empty());
        assert!(parse_hibp_breaches("{}").is_err());
    }

    #[test]
    fn sha1_known_vectors_and_k_anonymity_split() {
        assert_eq!(sha1_hex_upper(b"password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(sha1_hex_upper(b"abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D");
        assert_eq!(sha1_hex_upper(b""), "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709");
        let (prefix, suffix) = pwned_password_prefix("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix.len(), 35);
    }

    #[test]
    fn pwned_password_range_parse() {
        let (_, suffix) = pwned_password_prefix("password");
        let body = format!("0018A45C4D1DEF81644B54AB7F969B88D65:2\r\n{suffix}:9545824\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:1");
        assert_eq!(parse_pwned_password_range(&body, &suffix), Some(9545824));
        assert_eq!(parse_pwned_password_range(&body, &"F".repeat(35)), None);
        assert_eq!(pwned_password_signal(10).kind, "pwned_password");
    }

    // ---- rate-limit cache (fake clock)
    #[test]
    fn cache_ttl_expiry() {
        let mut c: RateLimitCache<String> = RateLimitCache::new(3600, 15);
        c.put("example.com", "clean".to_string(), 1000);
        assert_eq!(c.get("example.com", 2000).as_deref(), Some("clean"));
        assert_eq!(c.get("example.com", 1000 + 3600), None); // TTL boundary
        assert_eq!(c.get("missing", 1000), None);
    }

    #[test]
    fn cache_min_interval_and_backoff() {
        let mut c: RateLimitCache<u32> = RateLimitCache::new(60, 15);
        assert!(c.may_fetch(100).is_ok());
        c.record_fetch(100);
        assert_eq!(c.may_fetch(110), Err(5));
        assert!(c.may_fetch(115).is_ok());
        assert_eq!(c.record_failure(115), 2);
        assert_eq!(c.may_fetch(116), Err(1));
        assert_eq!(c.record_failure(117), 4);
        assert_eq!(c.may_fetch(120), Err(1));
        c.record_success();
        assert!(c.may_fetch(200).is_ok());
        // Backoff caps at 3600.
        let mut delay = 0;
        for _ in 0..20 {
            delay = c.record_failure(1000);
        }
        assert_eq!(delay, 3600);
    }

    // ---- dates / RDAP
    #[test]
    fn iso8601_parsing() {
        assert_eq!(parse_iso8601("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601("1970-01-02"), Some(86400));
        // +05:30 offset cancels to epoch.
        assert_eq!(parse_iso8601("1970-01-01T05:30:00+05:30"), Some(0));
        assert_eq!(parse_iso8601("garbage"), None);
        assert_eq!(parse_iso8601("2026-13-01"), None);
    }

    #[test]
    fn rdap_young_and_old_domain() {
        let now = parse_iso8601("2026-12-27T00:00:00Z").unwrap();
        let young = r#"{"events":[{"eventAction":"registration","eventDate":"2026-12-22T00:00:00Z"},{"eventAction":"expiration","eventDate":"2027-12-22T00:00:00Z"}]}"#;
        let info = parse_rdap_domain(young, "sbi-kyc.example", now).unwrap().unwrap();
        assert_eq!(info.age_days, 5);
        assert_eq!(kinds(&info.signals), ["domain_young"]);
        assert_eq!(info.signals[0].severity, 75.0);

        let old = r#"{"events":[{"eventAction":"registration","eventDate":"2015-03-01T00:00:00Z"}]}"#;
        let info = parse_rdap_domain(old, "example.com", now).unwrap().unwrap();
        assert!(info.age_days > 4000);
        assert!(info.signals.is_empty());

        assert!(parse_rdap_domain("{}", "x.example", now).unwrap().is_none());
        assert!(parse_rdap_domain("nope", "x.example", now).is_err());
    }

    // ---- SSL
    const SSL_FIXTURE: &str = "\
subject=CN = example.com
issuer=C = US, O = Let's Encrypt, CN = R3
notBefore=Oct 17 12:00:00 2026 GMT
notAfter=Jan 15 12:00:00 2027 GMT
Verify return code: 0 (ok)";

    #[test]
    fn ssl_fixture_ok_expiring_expired_and_verify_fail() {
        let now = parse_iso8601("2026-12-27T00:00:00Z").unwrap();
        let info = parse_openssl_s_client(SSL_FIXTURE, "example.com", now);
        assert!(info.issuer.unwrap().contains("Let's Encrypt"));
        assert_eq!(info.verify_ok, Some(true));
        assert_eq!(info.days_left, Some(19));
        assert!(info.signals.is_empty());

        let soon = SSL_FIXTURE.replace("Jan 15 12:00:00 2027", "Dec 30 12:00:00 2026");
        assert_eq!(kinds(&parse_openssl_s_client(&soon, "example.com", now).signals), ["ssl_expiring_soon"]);

        let expired = SSL_FIXTURE.replace("Jan 15 12:00:00 2027", "Nov 15 12:00:00 2026");
        assert_eq!(kinds(&parse_openssl_s_client(&expired, "example.com", now).signals), ["ssl_expired"]);

        let bad_verify = SSL_FIXTURE.replace("Verify return code: 0 (ok)", "Verify return code: 21 (unable to verify the first certificate)");
        let info = parse_openssl_s_client(&bad_verify, "example.com", now);
        assert_eq!(info.verify_ok, Some(false));
        assert_eq!(kinds(&info.signals), ["ssl_verify_failed"]);

        // Long form from `openssl x509 -text` style output.
        let long = "Issuer: C = IN, O = Example CA\nNot After : Jan  5 00:00:00 2027 GMT";
        let info = parse_openssl_s_client(long, "example.com", now);
        assert_eq!(info.days_left, Some(9));
    }

    // ---- look-alike (mirrors TS checkUrl tests)
    #[test]
    fn lookalike_mirrors_ts_rules() {
        assert!(kinds(&check_url_local("https://sbi-kyc-update.xyz/login")).contains(&"lookalike_brand"));
        assert!(check_url_local("https://www.onlinesbi.sbi/").is_empty());
        assert!(check_url_local("https://www.hdfcbank.com/").is_empty());
        let ip = check_url_local("http://192.168.1.5/login");
        assert!(kinds(&ip).contains(&"ip_host") && kinds(&ip).contains(&"no_https"));
        assert!(kinds(&check_url_local("https://xn--sbi-9na.example/")).contains(&"punycode"));
        assert!(kinds(&check_url_local("https://sbi.co.in@evil.example/")).contains(&"at_trick"));
        assert_eq!(kinds(&check_url_local("not a url")), ["invalid_url"]);
    }
}
