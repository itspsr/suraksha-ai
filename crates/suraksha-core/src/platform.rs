//! Platform abstraction (v0.3.0): one honest place that knows how Windows,
//! macOS and Linux differ — firewall backend, persistence/startup locations,
//! quick-scan hotspots, and which built-in protection SurakshaAI sits beside
//! (it never replaces or disables it).
//!
//! Design rules:
//! - Every function is pure and takes an [`OperatingSystem`] value, so all
//!   branches are unit-testable on any host (CI runs Linux/Windows/macOS).
//!   Only [`OperatingSystem::current`] reads the compile-time target.
//! - This module generates names/paths/notes only. It never executes
//!   privileged commands; callers decide, with user approval + elevation.
//! - Kali Linux / Ubuntu / Debian are all the Linux path. Kali often runs
//!   as root: see [`LINUX_ROOT_CAUTION`] — persistence under `/root` and a
//!   root-owned autostart entry are normal there, not automatically malware,
//!   and SurakshaAI itself should not be run as root for everyday use.
//! - Mobile (Android/iOS) is companion-only: there is no SurakshaAI mobile
//!   antivirus engine, and nothing here claims otherwise
//!   ([`MOBILE_COMPANION_NOTE`]).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatingSystem {
    Windows,
    #[serde(rename = "macos")]
    MacOs,
    Linux,
    Other,
}

impl OperatingSystem {
    /// OS this binary was compiled for.
    pub fn current() -> Self {
        Self::from_consts_os(std::env::consts::OS)
    }

    /// Map a `std::env::consts::OS` value ("windows", "macos", "linux", ...).
    pub fn from_consts_os(os: &str) -> Self {
        match os {
            "windows" => Self::Windows,
            "macos" => Self::MacOs,
            "linux" => Self::Linux,
            _ => Self::Other,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::MacOs => "macOS",
            Self::Linux => "Linux",
            Self::Other => "this operating system",
        }
    }

    /// Environment variable that holds the user's home directory.
    pub fn home_env_var(self) -> &'static str {
        match self {
            Self::Windows => "USERPROFILE",
            _ => "HOME",
        }
    }

    /// Tauri 2 bundle targets for this OS (mirrors src-tauri/tauri.*.conf.json).
    pub fn bundle_targets(self) -> &'static [&'static str] {
        match self {
            Self::Windows => &["nsis", "msi"],
            Self::MacOs => &["dmg", "app"],
            Self::Linux => &["deb", "appimage", "rpm"],
            Self::Other => &[],
        }
    }
}

/// Honest scope note: phones/tablets get a companion, not an AV engine.
pub const MOBILE_COMPANION_NOTE: &str = "Android/iOS: companion only. Mobile operating systems do not allow a third-party app to scan other apps or intercept traffic system-wide the way a desktop agent can, so SurakshaAI does not claim mobile antivirus protection; use the phone's built-in protections (Play Protect / iOS sandboxing + App Store review) and keep the OS updated.";

/// Kali (and any root-login Linux) caution, surfaced in UI/scripts.
pub const LINUX_ROOT_CAUTION: &str = "Running as root (common on Kali Linux): every program you launch has full system access, autostart/persistence lives under /root, and a single bad download can compromise the whole system. Prefer a normal user account for daily use and use sudo only for specific admin tasks; SurakshaAI does not need root for scanning your own files.";

/// The OS firewall SurakshaAI generates rules for (never its own packet filter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FirewallBackend {
    pub name: &'static str,
    /// Primary CLI used to generate rule commands, if any.
    pub tool: Option<&'static str>,
    pub note: &'static str,
    /// Changing rules needs admin/root on every supported OS.
    pub requires_elevation: bool,
}

pub fn firewall_backend(os: OperatingSystem) -> FirewallBackend {
    match os {
        OperatingSystem::Windows => FirewallBackend {
            name: "Windows Defender Firewall",
            tool: Some("netsh"),
            note: "Rules are added with `netsh advfirewall` and need administrator rights. Per-app allow/block rules are supported.",
            requires_elevation: true,
        },
        OperatingSystem::Linux => FirewallBackend {
            name: "ufw / firewalld (nftables/iptables)",
            tool: Some("ufw"),
            note: "Ubuntu/Kali/Debian use ufw; Fedora/RHEL-family use firewalld. Both need root/sudo. Neither does per-application rules like Windows Defender Firewall — rules are by port/address/protocol, so an app-only block cannot be expressed honestly here.",
            requires_elevation: true,
        },
        OperatingSystem::MacOs => FirewallBackend {
            name: "macOS Application Firewall + pf",
            tool: Some("pfctl"),
            note: "Per-app control is the built-in Application Firewall (System Settings > Network > Firewall, or socketfilterfw); packet filtering is pf, configured via /etc/pf.conf anchors and loaded with pfctl as root. SurakshaAI generates a pf rule line for your review and never silently edits pf.conf or disables the Application Firewall.",
            requires_elevation: true,
        },
        OperatingSystem::Other => FirewallBackend {
            name: "unsupported",
            tool: None,
            note: "No firewall backend is known for this operating system; SurakshaAI will not pretend to manage its firewall.",
            requires_elevation: true,
        },
    }
}

/// Built-in protection SurakshaAI complements and must leave switched on.
pub fn companion_protection_note(os: OperatingSystem) -> &'static str {
    match os {
        OperatingSystem::Windows => "Keep Microsoft Defender Antivirus and Windows Defender Firewall ON — SurakshaAI is a companion layer (explainable checks, scam/web defence, persistence watch), not a Defender replacement, and never disables it.",
        OperatingSystem::MacOs => "Keep Gatekeeper, XProtect and the macOS Application Firewall ON — SurakshaAI is a companion layer (explainable checks, scam/web defence, persistence watch), not a replacement for Apple's built-in protections. A distributed build also needs Apple notarization or Gatekeeper will warn/block it.",
        OperatingSystem::Linux => "Linux has no single built-in antivirus: install ClamAV (clamscan/freshclam) for signature scanning and keep ufw or firewalld enabled — SurakshaAI uses ClamAV when present and says so honestly when it is not installed. On Kali, also avoid daily root use.",
        OperatingSystem::Other => "Keep this operating system's built-in protections switched on; SurakshaAI is a companion layer, not a replacement for them.",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceKind {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    LaunchAgents,
    XdgAutostart,
    SystemdUserUnits,
    Crontab,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceScope {
    User,
    Machine,
}

/// One place programs can arrange to start automatically. `location` is a
/// filesystem path when one exists, otherwise a registry key / command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PersistenceLocation {
    pub kind: PersistenceKind,
    pub scope: PersistenceScope,
    pub location: String,
    pub note: &'static str,
}

fn loc(
    kind: PersistenceKind,
    scope: PersistenceScope,
    location: String,
    note: &'static str,
) -> PersistenceLocation {
    PersistenceLocation { kind, scope, location, note }
}

/// Join with the target OS's separator so generated paths read correctly even
/// when generated/tested on a different host.
fn join_for(os: OperatingSystem, base: &Path, parts: &[&str]) -> String {
    let sep = if os == OperatingSystem::Windows { "\\" } else { "/" };
    let mut s = base.to_string_lossy().trim_end_matches(['/', '\\']).to_string();
    for p in parts {
        s.push_str(sep);
        s.push_str(p);
    }
    s
}

/// Persistence/startup locations for `os`. `home` is the user's home dir when
/// known; without it, `~`-style placeholders are returned instead of guesses.
pub fn persistence_locations(
    os: OperatingSystem,
    home: Option<&Path>,
) -> Vec<PersistenceLocation> {
    use PersistenceKind::*;
    use PersistenceScope::*;
    match os {
        OperatingSystem::Windows => {
            let startup = match home {
                Some(h) => join_for(os, h, &[
                    "AppData", "Roaming", "Microsoft", "Windows", "Start Menu",
                    "Programs", "Startup",
                ]),
                None => r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup".to_string(),
            };
            vec![
                loc(RegistryRun, User, r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                    "Per-user programs started at sign-in."),
                loc(RegistryRunOnce, User, r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce".into(),
                    "Per-user one-time sign-in entries (installers use this; so does malware)."),
                loc(RegistryRun, Machine, r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                    "Machine-wide sign-in programs; writing here needs admin."),
                loc(RegistryRunOnce, Machine, r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce".into(),
                    "Machine-wide one-time sign-in entries; writing here needs admin."),
                loc(RegistryRun, Machine, r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run".into(),
                    "32-bit view of the machine Run key on 64-bit Windows."),
                loc(StartupFolder, User, startup,
                    "Shortcuts/programs in the user's Startup folder run at sign-in."),
                loc(StartupFolder, Machine, r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp".into(),
                    "Machine-wide Startup folder; writing here needs admin."),
            ]
        }
        OperatingSystem::MacOs => {
            let user_agents = match home {
                Some(h) => join_for(os, h, &["Library", "LaunchAgents"]),
                None => "~/Library/LaunchAgents".to_string(),
            };
            vec![
                loc(LaunchAgents, User, user_agents,
                    "Per-user launchd agents (.plist) started at login."),
                loc(LaunchAgents, Machine, "/Library/LaunchAgents".into(),
                    "Machine-wide launchd agents started for every user at login."),
                loc(LaunchAgents, Machine, "/Library/LaunchDaemons".into(),
                    "Machine-wide launchd daemons started at boot as root; treat new entries seriously."),
            ]
        }
        OperatingSystem::Linux => {
            // Ubuntu/Kali/Debian and every other distro share this path.
            // Note: as root (Kali default in some setups) `home` is /root, so
            // these resolve under /root — see LINUX_ROOT_CAUTION.
            let (autostart, systemd_user) = match home {
                Some(h) => (
                    join_for(os, h, &[".config", "autostart"]),
                    join_for(os, h, &[".config", "systemd", "user"]),
                ),
                None => (
                    "~/.config/autostart".to_string(),
                    "~/.config/systemd/user".to_string(),
                ),
            };
            vec![
                loc(XdgAutostart, User, autostart,
                    "XDG autostart .desktop entries run at graphical login."),
                loc(XdgAutostart, Machine, "/etc/xdg/autostart".into(),
                    "Machine-wide XDG autostart entries."),
                loc(SystemdUserUnits, User, systemd_user,
                    "systemd user units (.service/.timer) enabled for this user."),
                loc(Crontab, User, "crontab -l".into(),
                    "This user's crontab; @reboot lines run at boot. Read with `crontab -l`, never edited silently."),
                loc(Crontab, Machine, "/etc/crontab and /etc/cron.d".into(),
                    "System crontab and drop-in jobs; writing here needs root."),
            ]
        }
        OperatingSystem::Other => Vec::new(),
    }
}

/// Folders a quick scan should look at first for `os`: the places downloads
/// and dropped files actually land, plus that OS's user persistence folder.
/// Pure path generation — callers filter to paths that exist.
pub fn quick_scan_hotspots(os: OperatingSystem, home: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = home else { return Vec::new() };
    let mut out: Vec<PathBuf> = ["Downloads", "Desktop", "Documents"]
        .iter()
        .map(|d| home.join(d))
        .collect();
    match os {
        OperatingSystem::Windows => out.push(
            home.join("AppData").join("Roaming").join("Microsoft").join("Windows")
                .join("Start Menu").join("Programs").join("Startup"),
        ),
        OperatingSystem::MacOs => out.push(home.join("Library").join("LaunchAgents")),
        OperatingSystem::Linux => {
            out.push(home.join(".config").join("autostart"));
            out.push(home.join(".config").join("systemd").join("user"));
        }
        OperatingSystem::Other => {}
    }
    out
}

/// True when `home` looks like the root account's home on Linux (Kali caution).
pub fn is_root_home(os: OperatingSystem, home: Option<&Path>) -> bool {
    os == OperatingSystem::Linux && home == Some(Path::new("/root"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [OperatingSystem; 4] = [
        OperatingSystem::Windows,
        OperatingSystem::MacOs,
        OperatingSystem::Linux,
        OperatingSystem::Other,
    ];

    #[test]
    fn os_detection_mapping() {
        assert_eq!(OperatingSystem::from_consts_os("windows"), OperatingSystem::Windows);
        assert_eq!(OperatingSystem::from_consts_os("macos"), OperatingSystem::MacOs);
        assert_eq!(OperatingSystem::from_consts_os("linux"), OperatingSystem::Linux);
        assert_eq!(OperatingSystem::from_consts_os("android"), OperatingSystem::Other);
        assert_eq!(OperatingSystem::from_consts_os("ios"), OperatingSystem::Other);
        assert_eq!(OperatingSystem::current(), OperatingSystem::from_consts_os(std::env::consts::OS));
    }

    #[test]
    fn firewall_backends_per_os() {
        assert_eq!(firewall_backend(OperatingSystem::Windows).tool, Some("netsh"));
        assert!(firewall_backend(OperatingSystem::Windows).name.contains("Defender Firewall"));
        let linux = firewall_backend(OperatingSystem::Linux);
        assert!(linux.name.contains("ufw") && linux.name.contains("firewalld"));
        assert!(linux.note.contains("per-application"), "must be honest about ufw limits");
        let mac = firewall_backend(OperatingSystem::MacOs);
        assert_eq!(mac.tool, Some("pfctl"));
        assert!(mac.note.contains("Application Firewall"));
        assert!(mac.note.contains("never silently edits pf.conf"));
        assert_eq!(firewall_backend(OperatingSystem::Other).tool, None);
        for os in ALL {
            assert!(firewall_backend(os).requires_elevation, "{os:?}");
        }
    }

    #[test]
    fn companion_notes_name_builtin_protection() {
        assert!(companion_protection_note(OperatingSystem::Windows).contains("Defender"));
        let mac = companion_protection_note(OperatingSystem::MacOs);
        assert!(mac.contains("XProtect") && mac.contains("Gatekeeper") && mac.contains("notarization"));
        let linux = companion_protection_note(OperatingSystem::Linux);
        assert!(linux.contains("ClamAV") && linux.contains("ufw") && linux.contains("Kali"));
        assert!(MOBILE_COMPANION_NOTE.contains("companion only"));
        assert!(MOBILE_COMPANION_NOTE.contains("does not claim mobile antivirus"));
    }

    #[test]
    fn windows_persistence_locations() {
        let locs = persistence_locations(OperatingSystem::Windows, Some(Path::new(r"C:\Users\asha")));
        let text: Vec<&str> = locs.iter().map(|l| l.location.as_str()).collect();
        assert!(text.iter().any(|t| t.contains(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run")));
        assert!(text.iter().any(|t| t.contains("RunOnce")));
        assert!(text.iter().any(|t| t.contains("WOW6432Node")));
        assert!(text.iter().any(|t| t.ends_with(r"Programs\Startup")), "{text:?}");
        assert!(locs.iter().any(|l| l.scope == PersistenceScope::Machine));
        // No home known -> placeholder, not a guessed user path.
        let locs = persistence_locations(OperatingSystem::Windows, None);
        assert!(locs.iter().any(|l| l.location.starts_with("%APPDATA%")));
    }

    #[test]
    fn macos_persistence_locations() {
        let locs = persistence_locations(OperatingSystem::MacOs, Some(Path::new("/Users/asha")));
        let text: Vec<&str> = locs.iter().map(|l| l.location.as_str()).collect();
        assert!(text.contains(&"/Users/asha/Library/LaunchAgents"));
        assert!(text.contains(&"/Library/LaunchAgents"));
        assert!(text.contains(&"/Library/LaunchDaemons"));
        let locs = persistence_locations(OperatingSystem::MacOs, None);
        assert!(locs.iter().any(|l| l.location == "~/Library/LaunchAgents"));
    }

    #[test]
    fn linux_persistence_locations_kali_ubuntu_same_path() {
        for home in ["/home/asha", "/root"] {
            let locs = persistence_locations(OperatingSystem::Linux, Some(Path::new(home)));
            let text: Vec<&str> = locs.iter().map(|l| l.location.as_str()).collect();
            assert!(text.contains(&format!("{home}/.config/autostart").as_str()), "{text:?}");
            assert!(text.contains(&format!("{home}/.config/systemd/user").as_str()));
            assert!(text.contains(&"/etc/xdg/autostart"));
            assert!(text.contains(&"crontab -l"));
            assert!(text.iter().any(|t| t.contains("/etc/cron.d")));
        }
        assert!(is_root_home(OperatingSystem::Linux, Some(Path::new("/root"))));
        assert!(!is_root_home(OperatingSystem::Linux, Some(Path::new("/home/asha"))));
        assert!(!is_root_home(OperatingSystem::MacOs, Some(Path::new("/root"))));
        assert!(LINUX_ROOT_CAUTION.contains("Kali") && LINUX_ROOT_CAUTION.contains("root"));
    }

    #[test]
    fn quick_scan_hotspots_per_os() {
        let win = quick_scan_hotspots(OperatingSystem::Windows, Some(Path::new("/home/asha")));
        assert!(win.iter().any(|p| p.ends_with("Downloads")));
        assert!(win.iter().any(|p| p.ends_with("Startup")));
        let mac = quick_scan_hotspots(OperatingSystem::MacOs, Some(Path::new("/Users/asha")));
        assert!(mac.iter().any(|p| p.ends_with("LaunchAgents")));
        assert!(mac.iter().any(|p| p.ends_with("Documents")));
        let linux = quick_scan_hotspots(OperatingSystem::Linux, Some(Path::new("/home/asha")));
        assert!(linux.iter().any(|p| p.ends_with("autostart")));
        assert!(linux.iter().any(|p| p.ends_with("user")));
        assert!(quick_scan_hotspots(OperatingSystem::Linux, None).is_empty());
    }

    #[test]
    fn bundle_targets_and_home_var() {
        assert_eq!(OperatingSystem::Windows.bundle_targets(), &["nsis", "msi"]);
        assert_eq!(OperatingSystem::MacOs.bundle_targets(), &["dmg", "app"]);
        assert_eq!(OperatingSystem::Linux.bundle_targets(), &["deb", "appimage", "rpm"]);
        assert!(OperatingSystem::Other.bundle_targets().is_empty());
        assert_eq!(OperatingSystem::Windows.home_env_var(), "USERPROFILE");
        assert_eq!(OperatingSystem::Linux.home_env_var(), "HOME");
        assert!(persistence_locations(OperatingSystem::Other, Some(Path::new("/home/x"))).is_empty());
    }
}
