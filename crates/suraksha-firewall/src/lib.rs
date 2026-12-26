//! SurakshaAI Firewall & Network agent (Agent 3).
//!
//! v1 is built on the OS firewall — Windows Defender Firewall driven through
//! `netsh advfirewall` — **not** on WFP (Windows Filtering Platform) kernel
//! callouts. That means: no kernel driver, no per-packet inspection, and rule
//! changes need administrator rights on Windows. Everything that can be pure
//! (rule -> netsh command generation, all output/feed parsers, blocklist
//! matching, exposure classification) is pure and fixture-tested on any OS.
//! Only the thin "run the command" layer is `cfg(windows)` / per-OS, and on
//! an unsupported OS it returns [`FirewallError::Unsupported`] carrying the
//! exact command that *would* run, instead of pretending it worked.
//!
//! Threat-feed fetching deliberately uses the system `curl` binary
//! (`curl.exe` ships with Windows 10 1803+; `curl` is standard on Linux)
//! instead of an HTTP/TLS crate: it keeps this crate to serde + serde_json,
//! avoids shipping a second TLS stack, and the parser/cache logic stays pure
//! and testable offline. If `curl` is missing, fetch fails honestly and the
//! cached blocklist (even stale) remains usable — see [`blocklist`].
//!
//! Signals produced here feed the Brain (`suraksha_core::evaluate_risk`);
//! this crate never blocks/deletes anything on its own initiative. Applying
//! a rule is an explicit caller action.

pub mod blocklist;
pub mod features50;
pub mod connections;
pub mod exposure;
pub mod rules;
pub mod wifi;
pub mod wifi_guard;

pub use blocklist::{
    check_ip_or_domain, fetch_blocklist, fetch_default_blocklist, normalize_domain,
    parse_blocklist_lines, parse_feodo_json, BlockEntry, Blocklist, BlocklistCache, CidrV4,
    EntryKind, Match, DEFAULT_FEED_URL, DEFAULT_TTL_SECS,
};
pub use connections::{
    list_connections, parse_netstat_ano, parse_ss, ConnProto, Connection, Endpoint,
};
pub use exposure::{
    classify_listening, exposure_signals, risky_port_info, BindScope, ExposureFinding, RiskyPort,
};
pub use rules::{
    apply_rule, delete_rule, netsh_add_command, netsh_command_string, netsh_delete_command,
    pf_rule_line, platform_add_command, platform_delete_command, safe_defaults_description,
    safe_defaults_description_for, Direction, FirewallRule, PlatformFirewallCommand, Protocol,
    RuleAction, RuleStore, SAFE_DEFAULTS,
};
pub use wifi::{
    classify_wifi_security, current_wifi, parse_netsh_wlan_interfaces, parse_nmcli_wifi,
    wifi_signal, WifiInfo, WifiSecurity,
};

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub enum FirewallError {
    /// This OS cannot perform the action. `command` is what would have run
    /// on the supported OS, so the UI can show/explain it honestly.
    Unsupported { action: String, command: String },
    /// Windows refused the change, almost certainly because the process is
    /// not elevated. The caller should ask the user to re-run as admin.
    AdminRequired { command: String, detail: String },
    /// A helper command ran but failed (non-zero exit / spawn failure).
    CommandFailed { command: String, detail: String },
    /// Data source unavailable on this machine (e.g. no Wi-Fi interface,
    /// `nmcli` not installed). Not a security finding by itself.
    Unavailable { detail: String },
    Validation(String),
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FirewallError::Unsupported { action, command } => write!(
                f,
                "unsupported on this OS: {action}; would run: {command}"
            ),
            FirewallError::AdminRequired { command, detail } => write!(
                f,
                "administrator rights required to run `{command}`: {detail}"
            ),
            FirewallError::CommandFailed { command, detail } => {
                write!(f, "command `{command}` failed: {detail}")
            }
            FirewallError::Unavailable { detail } => write!(f, "unavailable: {detail}"),
            FirewallError::Validation(m) => write!(f, "invalid input: {m}"),
            FirewallError::Io(e) => write!(f, "io error: {e}"),
            FirewallError::Json(e) => write!(f, "json error: {e}"),
        }
    }
}

impl std::error::Error for FirewallError {}

impl From<std::io::Error> for FirewallError {
    fn from(e: std::io::Error) -> Self {
        FirewallError::Io(e)
    }
}

impl From<serde_json::Error> for FirewallError {
    fn from(e: serde_json::Error) -> Self {
        FirewallError::Json(e)
    }
}

pub type Result<T> = std::result::Result<T, FirewallError>;

/// Seconds since the Unix epoch (0 if the system clock is before 1970).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Run a helper command and return stdout as text. Shared by the per-OS
/// runners; never goes through a shell, so arguments cannot be injected.
pub(crate) fn run_capture(program: &str, args: &[&str]) -> Result<String> {
    let display = format!("{} {}", program, args.join(" "));
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| FirewallError::CommandFailed {
            command: display.clone(),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(FirewallError::CommandFailed {
            command: display,
            detail: format!(
                "exit {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
