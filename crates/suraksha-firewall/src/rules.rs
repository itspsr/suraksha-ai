//! Per-app firewall rule model, JSON persistence, and pure per-OS command
//! generation via `suraksha_core::platform`: `netsh advfirewall` (Windows
//! Defender Firewall), `ufw`/`firewalld` (Linux), and a pf rule line +
//! Application Firewall note (macOS — pf.conf is never edited silently).
//!
//! Execution is Windows-only and requires elevation; everywhere else
//! [`apply_rule`]/[`delete_rule`] return
//! [`FirewallError::Unsupported`] with the platform command/note that would
//! apply, instead of pretending a privileged command ran. Generated
//! commands are never executed in tests.

use serde::{Deserialize, Serialize};
use std::path::Path;
use suraksha_core::platform::{firewall_backend, OperatingSystem};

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

/// Safe-default posture per OS (pure; testable for every branch).
pub fn safe_defaults_description_for(os: OperatingSystem) -> &'static str {
    match os {
        OperatingSystem::Windows => SAFE_DEFAULTS,
        OperatingSystem::Linux => "Safe defaults: ufw (Ubuntu/Kali/Debian) or firewalld enabled with inbound \
            connections blocked/denied by default unless an explicit allow rule exists, outbound allowed \
            by default. SurakshaAI never enables/disables the firewall or changes the default policy \
            silently — it generates named port/address rules for the user to approve, which need \
            root/sudo. ufw/firewalld cannot do per-application rules like Windows Defender Firewall.",
        OperatingSystem::MacOs => "Safe defaults: macOS Application Firewall ON (inbound connections \
            blocked unless an app is explicitly allowed; stealth mode recommended), Gatekeeper and \
            XProtect left on. SurakshaAI never edits /etc/pf.conf or changes Application Firewall \
            settings silently — pf rules are generated for review and need root (pfctl) to load.",
        OperatingSystem::Other => "Safe defaults: keep this operating system's built-in firewall ON with \
            inbound connections blocked by default. SurakshaAI does not manage an unknown firewall backend.",
    }
}

pub fn safe_defaults_description() -> &'static str {
    safe_defaults_description_for(OperatingSystem::current())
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

/// A firewall rule translated for one OS. `argv` is `None` when that OS
/// honestly cannot express the rule (e.g. per-app block on ufw, or macOS
/// where pf.conf must not be edited silently) — `note` then explains what
/// the user can do instead. Nothing here is executed by generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlatformFirewallCommand {
    pub os: OperatingSystem,
    pub backend: &'static str,
    pub argv: Option<Vec<String>>,
    /// Equivalent command for the other common Linux backend (firewalld).
    pub alternative_argv: Option<Vec<String>>,
    pub note: String,
    pub requires_elevation: bool,
}

impl PlatformFirewallCommand {
    /// Display form: the argv if there is one, otherwise the honest note.
    pub fn display(&self) -> String {
        match &self.argv {
            Some(argv) => netsh_command_string(argv),
            None => self.note.clone(),
        }
    }
}

fn ufw_rule_spec(rule: &FirewallRule, delete: bool) -> Option<Vec<String>> {
    // ufw/firewalld match port/address/protocol only — an app path alone
    // cannot be expressed, so return None rather than a fake equivalent.
    let port = match rule.direction {
        Direction::In => rule.local_port.or(rule.remote_port),
        Direction::Out => rule.remote_port.or(rule.local_port),
    };
    if rule.remote_address.is_none() && port.is_none() {
        return None;
    }
    let mut cmd: Vec<String> = vec!["ufw".into()];
    if delete {
        cmd.push("delete".into());
    }
    cmd.push(match rule.action {
        RuleAction::Allow => "allow".into(),
        RuleAction::Block => "deny".into(),
    });
    cmd.push(rule.direction.netsh().into()); // ufw also uses in/out
    if let Some(addr) = &rule.remote_address {
        cmd.push(match rule.direction {
            Direction::In => "from".into(),
            Direction::Out => "to".into(),
        });
        cmd.push(addr.clone());
    }
    if let Some(port) = port {
        cmd.push("port".into());
        cmd.push(port.to_string());
    }
    if let Some(proto) = rule.protocol {
        cmd.push("proto".into());
        cmd.push(proto.netsh().to_ascii_lowercase());
    }
    Some(cmd)
}

fn firewalld_rule_command(rule: &FirewallRule, delete: bool) -> Option<Vec<String>> {
    let port = match rule.direction {
        Direction::In => rule.local_port.or(rule.remote_port),
        Direction::Out => rule.remote_port.or(rule.local_port),
    };
    if rule.remote_address.is_none() && port.is_none() {
        return None;
    }
    let mut rich = String::from("rule family=\"ipv4\"");
    if let Some(addr) = &rule.remote_address {
        let side = match rule.direction {
            Direction::In => "source",
            Direction::Out => "destination",
        };
        rich.push_str(&format!(" {side} address=\"{addr}\""));
    }
    if let Some(port) = port {
        let proto = rule.protocol.map(|p| p.netsh().to_ascii_lowercase())
            .unwrap_or_else(|| "tcp".into());
        rich.push_str(&format!(" port port=\"{port}\" protocol=\"{proto}\""));
    }
    rich.push_str(match rule.action {
        RuleAction::Allow => " accept",
        RuleAction::Block => " reject",
    });
    Some(vec![
        "firewall-cmd".into(),
        "--permanent".into(),
        format!("--{}-rich-rule={rich}", if delete { "remove" } else { "add" }),
    ])
}

/// Pure pf rule line for macOS, for the user to review/add to a pf anchor.
/// Generated only — SurakshaAI never writes /etc/pf.conf or runs pfctl.
pub fn pf_rule_line(rule: &FirewallRule) -> Option<String> {
    let port = match rule.direction {
        Direction::In => rule.local_port.or(rule.remote_port),
        Direction::Out => rule.remote_port.or(rule.local_port),
    };
    if rule.remote_address.is_none() && port.is_none() {
        return None;
    }
    let mut line = format!(
        "{} {}",
        match rule.action { RuleAction::Allow => "pass", RuleAction::Block => "block" },
        rule.direction.netsh()
    );
    if let Some(proto) = rule.protocol {
        line.push_str(&format!(" proto {}", proto.netsh().to_ascii_lowercase()));
    }
    match (rule.direction, &rule.remote_address) {
        (Direction::In, Some(addr)) => line.push_str(&format!(" from {addr}")),
        (Direction::Out, Some(addr)) => line.push_str(&format!(" to {addr}")),
        _ => {}
    }
    if let Some(port) = port {
        line.push_str(&format!(" port {port}"));
    }
    Some(line)
}

fn platform_command(os: OperatingSystem, rule: &FirewallRule, delete: bool) -> Result<PlatformFirewallCommand> {
    rule.validate()?;
    let backend = firewall_backend(os);
    let base = PlatformFirewallCommand {
        os,
        backend: backend.name,
        argv: None,
        alternative_argv: None,
        note: String::new(),
        requires_elevation: backend.requires_elevation,
    };
    Ok(match os {
        OperatingSystem::Windows => PlatformFirewallCommand {
            argv: Some(if delete { netsh_delete_command(rule)? } else { netsh_add_command(rule)? }),
            note: "Windows Defender Firewall rule via netsh; needs administrator rights.".into(),
            ..base
        },
        OperatingSystem::Linux => {
            let argv = ufw_rule_spec(rule, delete);
            let note = if argv.is_some() {
                "Linux rule via ufw (firewalld equivalent in alternative_argv); needs root/sudo and is not run automatically. Per-application rules are not supported by ufw/firewalld.".into()
            } else {
                "ufw/firewalld cannot block/allow a single application by path like Windows Defender Firewall; add a port/address/protocol to this rule, or use the app's own network settings. No command was generated rather than faking an equivalent.".into()
            };
            PlatformFirewallCommand {
                alternative_argv: firewalld_rule_command(rule, delete),
                argv,
                note,
                ..base
            }
        }
        OperatingSystem::MacOs => {
            let note = match pf_rule_line(rule) {
                Some(line) => format!(
                    "macOS: review this pf rule line and add it to a pf anchor yourself, then load with `sudo pfctl -f /etc/pf.conf` — SurakshaAI never edits pf.conf silently. Per-app control is System Settings > Network > Firewall (Application Firewall). pf line: {line}"
                ),
                None => "macOS: per-app allow/block lives in System Settings > Network > Firewall (Application Firewall); pf (pfctl) matches port/address, not app paths, and SurakshaAI never edits /etc/pf.conf silently.".into(),
            };
            PlatformFirewallCommand { note, ..base }
        }
        OperatingSystem::Other => PlatformFirewallCommand {
            note: backend.note.into(),
            ..base
        },
    })
}

/// Pure: translate a rule-add for `os` (netsh / ufw+firewalld / pf note).
pub fn platform_add_command(os: OperatingSystem, rule: &FirewallRule) -> Result<PlatformFirewallCommand> {
    platform_command(os, rule, false)
}

/// Pure: translate a rule-delete for `os`.
pub fn platform_delete_command(os: OperatingSystem, rule: &FirewallRule) -> Result<PlatformFirewallCommand> {
    platform_command(os, rule, true)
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

/// Apply a rule. Execution is Windows (netsh) + elevation only; on Linux /
/// macOS this returns the platform command/note as `Unsupported` for the
/// user to approve and run with sudo — privileged commands are never run
/// silently or in tests.
pub fn apply_rule(rule: &FirewallRule) -> Result<String> {
    let cmd = platform_add_command(OperatingSystem::current(), rule)?;
    execute_platform(&cmd, "add firewall rule")
}

/// Remove a rule. Same execution policy as [`apply_rule`].
pub fn delete_rule(rule: &FirewallRule) -> Result<String> {
    let cmd = platform_delete_command(OperatingSystem::current(), rule)?;
    execute_platform(&cmd, "delete firewall rule")
}

#[cfg(windows)]
fn execute_platform(cmd: &PlatformFirewallCommand, action: &str) -> Result<String> {
    match &cmd.argv {
        Some(argv) => execute_netsh(argv, action),
        None => Err(FirewallError::Unsupported {
            action: format!("{action} via {}", cmd.backend),
            command: cmd.display(),
        }),
    }
}

#[cfg(not(windows))]
fn execute_platform(cmd: &PlatformFirewallCommand, action: &str) -> Result<String> {
    Err(FirewallError::Unsupported {
        action: format!(
            "{action} via {} (generated for your approval; needs admin/root, not run automatically)",
            cmd.backend
        ),
        command: cmd.display(),
    })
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
        // App-only rule: Linux/macOS cannot express it, so the error carries
        // the honest platform note — never a fake netsh/ufw command, and no
        // privileged command is executed.
        match apply_rule(&block_app()) {
            Err(FirewallError::Unsupported { action, command }) => {
                assert!(action.contains("not run automatically"), "{action}");
                assert!(
                    command.contains("cannot block/allow a single application")
                        || command.contains("Application Firewall"),
                    "{command}"
                );
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    fn block_remote() -> FirewallRule {
        let mut r = FirewallRule::for_app("Bad Host", r"C:\Bad\bad.exe", Direction::Out, RuleAction::Block);
        r.app_path = None;
        r.protocol = Some(Protocol::Tcp);
        r.remote_port = Some(443);
        r.remote_address = Some("203.0.113.0/24".into());
        r
    }

    #[test]
    fn platform_commands_per_os() {
        let win = platform_add_command(OperatingSystem::Windows, &block_remote()).unwrap();
        assert_eq!(win.argv.as_ref().unwrap()[0], "netsh");
        assert!(win.requires_elevation);

        let linux = platform_add_command(OperatingSystem::Linux, &block_remote()).unwrap();
        assert_eq!(
            linux.argv.as_ref().unwrap().join(" "),
            "ufw deny out to 203.0.113.0/24 port 443 proto tcp"
        );
        let alt = linux.alternative_argv.as_ref().unwrap();
        assert_eq!(alt[0], "firewall-cmd");
        assert!(alt[2].contains("destination address=\"203.0.113.0/24\""), "{alt:?}");
        assert!(alt[2].contains("reject"));
        let linux_del = platform_delete_command(OperatingSystem::Linux, &block_remote()).unwrap();
        assert_eq!(linux_del.argv.as_ref().unwrap()[..3].join(" "), "ufw delete deny");

        let mac = platform_add_command(OperatingSystem::MacOs, &block_remote()).unwrap();
        assert!(mac.argv.is_none(), "pf.conf must never be edited silently");
        assert!(mac.note.contains("pfctl") && mac.note.contains("Application Firewall"));
        assert_eq!(pf_rule_line(&block_remote()).unwrap(), "block out proto tcp to 203.0.113.0/24 port 443");

        // App-only rule: honest None on Linux/macOS, real rule on Windows.
        assert!(platform_add_command(OperatingSystem::Linux, &block_app()).unwrap().argv.is_none());
        assert!(platform_add_command(OperatingSystem::MacOs, &block_app()).unwrap().argv.is_none());
        assert!(platform_add_command(OperatingSystem::Windows, &block_app()).unwrap().argv.is_some());
        let other = platform_add_command(OperatingSystem::Other, &block_remote()).unwrap();
        assert!(other.argv.is_none() && other.note.contains("will not pretend"));
    }

    #[test]
    fn safe_defaults_mention_inbound_block() {
        for os in [OperatingSystem::Windows, OperatingSystem::Linux, OperatingSystem::MacOs] {
            assert!(safe_defaults_description_for(os).contains("inbound"), "{os:?}");
        }
        assert!(safe_defaults_description().contains("inbound"));
        assert_eq!(
            netsh_command_string(&netsh_default_policy_command()),
            "netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"
        );
    }
}
