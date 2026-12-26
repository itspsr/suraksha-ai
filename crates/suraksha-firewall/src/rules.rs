//! Per-app firewall rule model, JSON persistence, and pure generation of
//! `netsh advfirewall` commands (Windows Defender Firewall).
//!
//! Execution is Windows-only and requires elevation; everywhere else
//! [`apply_rule`]/[`delete_rule`] return
//! [`FirewallError::Unsupported`] with the command that would run.

use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::{FirewallError, Result};

/// Safe-default posture this agent assumes/recommends. Note the honest
/// limit: SurakshaAI v1 does not silently flip the machine-wide default
/// policy — it describes it and only changes rules the user approved.
pub const SAFE_DEFAULTS: &str = "Safe defaults: Windows Defender Firewall ON for all profiles \
    (Domain/Private/Public); inbound connections blocked by default unless an explicit allow \
    rule exists (blockinbound); outbound allowed by default (allowoutbound) with per-app block \
    rules for known-bad or user-blocked programs. SurakshaAI v1 never changes the machine-wide \
    default policy silently — it only adds/removes named rules the user approved, which need \
    administrator rights on Windows.";

pub fn safe_defaults_description() -> &'static str {
    SAFE_DEFAULTS
}

/// Command that *would* set the recommended default policy. Generated only —
/// deliberately not executed by this crate (machine-wide change, user/admin
/// decision in Windows settings or an elevated shell).
pub fn netsh_default_policy_command() -> Vec<String> {
    [
        "netsh",
        "advfirewall",
        "set",
        "allprofiles",
        "firewallpolicy",
        "blockinbound,allowoutbound",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    fn netsh(self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
}

impl RuleAction {
    fn netsh(self) -> &'static str {
        match self {
            RuleAction::Allow => "allow",
            RuleAction::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn netsh(self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
        }
    }
}

/// One per-app (or per-port/address) firewall rule.
///
/// `name` is the Defender Firewall rule name and must be unique per rule we
/// manage; prefixing with `SurakshaAI - ` (see [`FirewallRule::new`]) keeps
/// our rules identifiable and removable without touching anyone else's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirewallRule {
    /// Stable local id (not a Windows concept); used for store de-duplication.
    pub id: String,
    pub name: String,
    /// Full path to the program, e.g. `C:\Program Files\App\app.exe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
    pub direction: Direction,
    pub action: RuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    /// Remote IP, CIDR, or range as netsh accepts it, e.g. `203.0.113.0/24`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `domain`, `private`, `public`, or `any` (netsh default: any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

fn default_true() -> bool {
    true
}

impl FirewallRule {
    /// Convenience constructor for the common case: allow/block one app.
    /// `id` and the `SurakshaAI - ` name prefix are derived from `label`.
    pub fn for_app(label: &str, app_path: &str, direction: Direction, action: RuleAction) -> Self {
        let slug: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        FirewallRule {
            id: format!(
                "suraksha-{}-{}-{}",
                slug.trim_matches('-'),
                direction.netsh(),
                action.netsh()
            ),
            name: format!("SurakshaAI - {label}"),
            app_path: Some(app_path.to_string()),
            direction,
            action,
            protocol: None,
            local_port: None,
            remote_port: None,
            remote_address: None,
            enabled: true,
            profile: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let bad = |m: &str| FirewallError::Validation(m.to_string());
        if self.id.trim().is_empty() {
            return Err(bad("rule id must not be empty"));
        }
        if self.name.trim().is_empty() {
            return Err(bad("rule name must not be empty"));
        }
        // Quotes/newlines would break netsh argument quoting; reject outright
        // rather than trying to escape into a shell-like grammar.
        for (field, value) in [
            ("name", Some(self.name.as_str())),
            ("app_path", self.app_path.as_deref()),
            ("remote_address", self.remote_address.as_deref()),
            ("profile", self.profile.as_deref()),
        ] {
            if let Some(v) = value {
                if v.contains('"') || v.contains('\n') || v.contains('\r') {
                    return Err(bad(&format!("{field} must not contain quotes or newlines")));
                }
            }
        }
        if self.app_path.is_none()
            && self.local_port.is_none()
            && self.remote_port.is_none()
            && self.remote_address.is_none()
        {
            return Err(bad(
                "rule needs at least one of app_path, local_port, remote_port, remote_address",
            ));
        }
        if let Some(p) = &self.profile {
            if !matches!(
                p.to_ascii_lowercase().as_str(),
                "domain" | "private" | "public" | "any"
            ) {
                return Err(bad("profile must be domain, private, public, or any"));
            }
        }
        // netsh only accepts localport/remoteport together with a protocol.
        if (self.local_port.is_some() || self.remote_port.is_some()) && self.protocol.is_none() {
            return Err(bad("a port restriction requires protocol tcp or udp"));
        }
        Ok(())
    }
}

/// Pure: argv for `netsh advfirewall firewall add rule ...`.
/// Returned as argv (not a shell string) so execution never needs a shell.
pub fn netsh_add_command(rule: &FirewallRule) -> Result<Vec<String>> {
    rule.validate()?;
    let mut cmd: Vec<String> = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        &format!("name={}", rule.name),
        &format!("dir={}", rule.direction.netsh()),
        &format!("action={}", rule.action.netsh()),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if let Some(app) = &rule.app_path {
        cmd.push(format!("program={app}"));
    }
    if let Some(proto) = rule.protocol {
        cmd.push(format!("protocol={}", proto.netsh()));
    }
    if let Some(port) = rule.local_port {
        cmd.push(format!("localport={port}"));
    }
    if let Some(port) = rule.remote_port {
        cmd.push(format!("remoteport={port}"));
    }
    if let Some(addr) = &rule.remote_address {
        cmd.push(format!("remoteip={addr}"));
    }
    if let Some(profile) = &rule.profile {
        cmd.push(format!("profile={}", profile.to_ascii_lowercase()));
    }
    cmd.push(format!("enable={}", if rule.enabled { "yes" } else { "no" }));
    Ok(cmd)
}

/// Pure: argv for deleting the rule by name.
pub fn netsh_delete_command(rule: &FirewallRule) -> Result<Vec<String>> {
    rule.validate()?;
    Ok(vec![
        "netsh".into(),
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={}", rule.name),
    ])
}

/// Human-readable form of an argv, quoting arguments that contain spaces.
/// For display/logging/`Unsupported` errors only — execution uses argv.
pub fn netsh_command_string(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if a.contains(char::is_whitespace) {
                // Quote the value part of key=value so it reads like netsh docs:
                // name="SurakshaAI - Foo", program="C:\Program Files\..."
                match a.split_once('=') {
                    Some((k, v)) => format!("{k}=\"{v}\""),
                    None => format!("\"{a}\""),
                }
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Apply a rule to Windows Defender Firewall. Windows + elevation only.
pub fn apply_rule(rule: &FirewallRule) -> Result<String> {
    let argv = netsh_add_command(rule)?;
    execute_netsh(&argv, "add firewall rule")
}

/// Remove a rule from Windows Defender Firewall. Windows + elevation only.
pub fn delete_rule(rule: &FirewallRule) -> Result<String> {
    let argv = netsh_delete_command(rule)?;
    execute_netsh(&argv, "delete firewall rule")
}

#[cfg(windows)]
fn execute_netsh(argv: &[String], _action: &str) -> Result<String> {
    let display = netsh_command_string(argv);
    let out = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .map_err(|e| FirewallError::CommandFailed {
            command: display.clone(),
            detail: e.to_string(),
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        return Ok(stdout.trim().to_string());
    }
    let detail = format!("{} {}", stdout.trim(), stderr.trim())
        .trim()
        .to_string();
    // netsh reports elevation problems in-band ("The requested operation
    // requires elevation") rather than via a distinct exit code.
    let lower = detail.to_ascii_lowercase();
    if lower.contains("elevation") || lower.contains("administrator") || lower.contains("access is denied") {
        Err(FirewallError::AdminRequired {
            command: display,
            detail,
        })
    } else {
        Err(FirewallError::CommandFailed {
            command: display,
            detail,
        })
    }
}

#[cfg(not(windows))]
fn execute_netsh(argv: &[String], action: &str) -> Result<String> {
    Err(FirewallError::Unsupported {
        action: format!("{action} via Windows Defender Firewall (netsh)"),
        command: netsh_command_string(argv),
    })
}

/// Local JSON persistence for the rules we manage (the source of truth for
/// "which rules are ours"; Windows itself remains the enforcement point).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleStore {
    pub rules: Vec<FirewallRule>,
}

impl RuleStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace by `id`.
    pub fn upsert(&mut self, rule: FirewallRule) -> Result<()> {
        rule.validate()?;
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Option<FirewallRule> {
        self.rules
            .iter()
            .position(|r| r.id == id)
            .map(|i| self.rules.remove(i))
    }

    pub fn get(&self, id: &str) -> Option<&FirewallRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let store: RuleStore = serde_json::from_str(text)?;
        for rule in &store.rules {
            rule.validate()?;
        }
        Ok(store)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        std::fs::write(path, self.to_json()?)?;
        Ok(())
    }

    /// Missing file = empty store (first run), not an error.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_json(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_app() -> FirewallRule {
        FirewallRule::for_app(
            "Bad App",
            r"C:\Program Files\Bad App\bad.exe",
            Direction::Out,
            RuleAction::Block,
        )
    }

    #[test]
    fn add_command_for_blocked_app() {
        let argv = netsh_add_command(&block_app()).unwrap();
        assert_eq!(
            argv,
            vec![
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=SurakshaAI - Bad App",
                "dir=out",
                "action=block",
                r"program=C:\Program Files\Bad App\bad.exe",
                "enable=yes",
            ]
        );
        assert_eq!(
            netsh_command_string(&argv),
            r#"netsh advfirewall firewall add rule name="SurakshaAI - Bad App" dir=out action=block program="C:\Program Files\Bad App\bad.exe" enable=yes"#
        );
    }

    #[test]
    fn add_command_with_protocol_ports_and_remote() {
        let mut rule = FirewallRule::for_app(
            "Game",
            r"C:\Games\game.exe",
            Direction::In,
            RuleAction::Allow,
        );
        rule.protocol = Some(Protocol::Udp);
        rule.local_port = Some(27015);
        rule.remote_address = Some("203.0.113.0/24".into());
        rule.profile = Some("Private".into());
        let s = netsh_command_string(&netsh_add_command(&rule).unwrap());
        assert!(s.contains("dir=in action=allow"));
        assert!(s.contains("protocol=UDP"));
        assert!(s.contains("localport=27015"));
        assert!(s.contains("remoteip=203.0.113.0/24"));
        assert!(s.contains("profile=private"));
    }

    #[test]
    fn delete_command_by_name() {
        let argv = netsh_delete_command(&block_app()).unwrap();
        assert_eq!(argv[3], "delete");
        assert_eq!(argv[4], "rule");
        assert_eq!(argv[5], "name=SurakshaAI - Bad App");
    }

    #[test]
    fn validation_rejects_injection_and_empty_rules() {
        let mut r = block_app();
        r.name = "x\" dir=in".into();
        assert!(netsh_add_command(&r).is_err());

        let mut r = block_app();
        r.app_path = None;
        assert!(r.validate().is_err());

        let mut r = block_app();
        r.local_port = Some(80); // port without protocol: netsh rejects this
        assert!(r.validate().is_err());
    }

    #[test]
    fn store_json_round_trip_and_upsert() {
        let mut store = RuleStore::new();
        store.upsert(block_app()).unwrap();
        let mut changed = block_app();
        changed.action = RuleAction::Allow;
        store.upsert(changed).unwrap();
        assert_eq!(store.rules.len(), 1);
        assert_eq!(store.rules[0].action, RuleAction::Allow);

        let json = store.to_json().unwrap();
        assert_eq!(RuleStore::from_json(&json).unwrap(), store);
        assert!(store.remove(&block_app().id).is_some());
        assert!(store.rules.is_empty());
    }

    #[test]
    fn store_load_missing_file_is_empty() {
        let path = std::env::temp_dir().join("suraksha-firewall-no-such-rules.json");
        let _ = std::fs::remove_file(&path);
        assert!(RuleStore::load(&path).unwrap().rules.is_empty());
    }

    #[cfg(not(windows))]
    #[test]
    fn apply_on_non_windows_is_honest_unsupported() {
        match apply_rule(&block_app()) {
            Err(FirewallError::Unsupported { command, .. }) => {
                assert!(command.starts_with("netsh advfirewall firewall add rule"));
                assert!(command.contains("action=block"));
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    #[test]
    fn safe_defaults_mention_inbound_block() {
        assert!(safe_defaults_description().contains("inbound"));
        assert_eq!(
            netsh_command_string(&netsh_default_policy_command()),
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"
        );
    }
}
