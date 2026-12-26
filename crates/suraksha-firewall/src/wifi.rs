//! Wi-Fi security check: is the current network Open/WEP (dangerous),
//! WPA (dated), or WPA2/WPA3 (fine)?
//!
//! Windows: parser for `netsh wlan show interfaces`. Linux: parser for
//! `nmcli -t -f ACTIVE,SSID,SECURITY,SIGNAL dev wifi`. If neither source is
//! available the runner returns [`FirewallError::Unavailable`] — "we could
//! not check" is never reported as "safe".

use serde::{Deserialize, Serialize};
use suraksha_core::{AgentId, Signal, TargetKind};

use crate::{run_capture, FirewallError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WifiSecurity {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    /// Transition mode advertising both WPA2 and WPA3.
    Wpa2Wpa3,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WifiInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    /// As reported, e.g. `WPA2-Personal`, `Open`, `WPA2` (nmcli).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    /// As reported, e.g. `CCMP`, `WEP`, `None` (netsh Cipher field).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radio_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u32>,
}

impl WifiInfo {
    pub fn security(&self) -> WifiSecurity {
        classify_wifi_security(
            self.auth.as_deref().unwrap_or(""),
            self.encryption.as_deref().unwrap_or(""),
        )
    }
}

/// Classify from auth + encryption strings as either OS reports them.
/// Order matters: check WPA3/WPA2 before WPA, WEP cipher before "Open"
/// auth (WEP networks report Authentication: Open / Shared with Cipher: WEP).
pub fn classify_wifi_security(auth: &str, encryption: &str) -> WifiSecurity {
    let a = auth.to_ascii_uppercase();
    let e = encryption.to_ascii_uppercase();
    let both = format!("{a} {e}");
    if both.contains("WEP") {
        return WifiSecurity::Wep;
    }
    let has_wpa3 = both.contains("WPA3") || both.contains("SAE");
    let has_wpa2 = both.contains("WPA2") || both.contains("RSNA");
    if has_wpa3 && has_wpa2 {
        return WifiSecurity::Wpa2Wpa3;
    }
    if has_wpa3 {
        return WifiSecurity::Wpa3;
    }
    if has_wpa2 {
        return WifiSecurity::Wpa2;
    }
    if both.contains("WPA") || both.contains("TKIP") {
        return WifiSecurity::Wpa;
    }
    if a.contains("OPEN")
        || a.trim() == "--"
        || a.trim().is_empty() && (e.contains("NONE") || e.trim().is_empty())
        || e.contains("NONE")
    {
        return WifiSecurity::Open;
    }
    WifiSecurity::Unknown
}

/// Parse `netsh wlan show interfaces` (first connected interface).
/// Returns `None` if no interface/SSID is present (Wi-Fi off / disconnected).
pub fn parse_netsh_wlan_interfaces(text: &str) -> Option<WifiInfo> {
    let mut info = WifiInfo::default();
    let mut saw_interface = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        match key.as_str() {
            "name" => saw_interface = true,
            "ssid" => {
                if info.ssid.is_none() && !value.is_empty() {
                    info.ssid = Some(value);
                }
            }
            // BSSID contains colons in the MAC; split_once keeps it whole,
            // and we deliberately do not store the router MAC.
            "authentication" => info.auth = Some(value),
            "cipher" => info.encryption = Some(value),
            "signal" => {
                info.signal_percent = value.trim_end_matches('%').trim().parse().ok();
            }
            "radio type" => info.radio_type = Some(value),
            "channel" => info.channel = value.parse().ok(),
            _ => {}
        }
        // Only the first interface: stop once a second one starts.
        if key == "name" && info.ssid.is_some() {
            break;
        }
    }
    if saw_interface && (info.ssid.is_some() || info.auth.is_some()) {
        Some(info)
    } else {
        None
    }
}

/// Parse `nmcli -t -f ACTIVE,SSID,SECURITY,SIGNAL dev wifi` output and
/// return the active (`yes:...`) network. nmcli terse mode escapes `:`
/// inside SSIDs as `\:`; SECURITY is `--` for open networks and may list
/// several modes (`WPA1 WPA2`, `WPA2 WPA3`).
pub fn parse_nmcli_wifi(text: &str) -> Option<WifiInfo> {
    for line in text.lines() {
        let fields = split_nmcli_line(line);
        if fields.len() < 4 || fields[0] != "yes" {
            continue;
        }
        return Some(WifiInfo {
            ssid: Some(fields[1].clone()).filter(|s| !s.is_empty()),
            auth: Some(fields[2].clone()),
            encryption: None,
            signal_percent: fields[3].trim().parse().ok(),
            radio_type: None,
            channel: None,
        });
    }
    None
}

fn split_nmcli_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(&next) = chars.peek() {
                    current.push(next);
                    chars.next();
                }
            }
            ':' => fields.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    fields.push(current);
    fields
}

/// Current Wi-Fi network via the OS tool, or honest `Unavailable`.
pub fn current_wifi() -> Result<WifiInfo> {
    #[cfg(windows)]
    {
        let text = run_capture("netsh", &["wlan", "show", "interfaces"])?;
        parse_netsh_wlan_interfaces(&text).ok_or_else(|| FirewallError::Unavailable {
            detail: "no connected Wi-Fi interface reported by netsh".into(),
        })
    }
    #[cfg(target_os = "linux")]
    {
        let text = run_capture(
            "nmcli",
            &["-t", "-f", "ACTIVE,SSID,SECURITY,SIGNAL", "dev", "wifi"],
        )
        .map_err(|e| FirewallError::Unavailable {
            detail: format!("nmcli Wi-Fi check unavailable: {e}"),
        })?;
        parse_nmcli_wifi(&text).ok_or_else(|| FirewallError::Unavailable {
            detail: "no active Wi-Fi network reported by nmcli".into(),
        })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(FirewallError::Unavailable {
            detail: "Wi-Fi check supported on Windows (netsh) and Linux (nmcli) only".into(),
        })
    }
}

/// Brain signal for a risky Wi-Fi network; `None` for WPA2/WPA3 (fine) and
/// for Unknown (we do not guess — the UI can show "could not determine").
pub fn wifi_signal(info: &WifiInfo) -> Option<Signal> {
    let ssid = info.ssid.as_deref().unwrap_or("this Wi-Fi network");
    let (severity, confidence, evidence) = match info.security() {
        WifiSecurity::Open => (
            80.0,
            0.95,
            format!(
                "Wi-Fi network \"{ssid}\" is open (no password): anyone nearby can join and may be able to see unencrypted traffic. Avoid banking/logins here, or use a VPN."
            ),
        ),
        WifiSecurity::Wep => (
            85.0,
            0.95,
            format!(
                "Wi-Fi network \"{ssid}\" uses WEP encryption, which is broken and can be cracked in minutes. Change the router to WPA2 or WPA3."
            ),
        ),
        WifiSecurity::Wpa => (
            55.0,
            0.9,
            format!(
                "Wi-Fi network \"{ssid}\" uses old WPA/TKIP security. WPA2 or WPA3 is strongly recommended."
            ),
        ),
        WifiSecurity::Wpa2 | WifiSecurity::Wpa3 | WifiSecurity::Wpa2Wpa3 | WifiSecurity::Unknown => {
            return None;
        }
    };
    Some(Signal {
        agent: AgentId::Firewall,
        kind: "wifi_security".into(),
        severity,
        confidence,
        evidence,
        target: info.ssid.clone(),
        target_kind: Some(TargetKind::Network),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Realistic `netsh wlan show interfaces` (Windows 11, WPA2).
    const NETSH_WPA2: &str = "\
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : 12345678-1234-1234-1234-1234567890ab
    Physical address       : aa:bb:cc:dd:ee:ff
    Interface type         : Primary
    State                  : connected
    SSID                   : HomeWiFi-5G
    BSSID                  : 11:22:33:44:55:66
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Connection mode        : Auto Connect
    Band                   : 5 GHz
    Channel                : 44
    Receive rate (Mbps)    : 866.7
    Transmit rate (Mbps)   : 866.7
    Signal                 : 82%
    Profile                : HomeWiFi-5G
";

    const NETSH_OPEN: &str = "\
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : FreeCafeWiFi
    Authentication         : Open
    Cipher                 : None
    Signal                 : 64%
";

    const NETSH_WEP: &str = "\
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : OldRouter
    Authentication         : Shared
    Cipher                 : WEP
    Signal                 : 71%
";

    #[test]
    fn netsh_wpa2_parses_and_is_safe() {
        let info = parse_netsh_wlan_interfaces(NETSH_WPA2).unwrap();
        assert_eq!(info.ssid.as_deref(), Some("HomeWiFi-5G"));
        assert_eq!(info.auth.as_deref(), Some("WPA2-Personal"));
        assert_eq!(info.encryption.as_deref(), Some("CCMP"));
        assert_eq!(info.signal_percent, Some(82));
        assert_eq!(info.channel, Some(44));
        assert_eq!(info.security(), WifiSecurity::Wpa2);
        assert!(wifi_signal(&info).is_none());
    }

    #[test]
    fn netsh_open_and_wep_are_dangerous() {
        let open = parse_netsh_wlan_interfaces(NETSH_OPEN).unwrap();
        assert_eq!(open.security(), WifiSecurity::Open);
        let sig = wifi_signal(&open).unwrap();
        assert_eq!(sig.kind, "wifi_security");
        assert!(sig.severity >= 80.0);
        assert!(sig.evidence.contains("FreeCafeWiFi"));

        let wep = parse_netsh_wlan_interfaces(NETSH_WEP).unwrap();
        assert_eq!(wep.security(), WifiSecurity::Wep);
        assert!(wifi_signal(&wep).unwrap().evidence.contains("WEP"));
    }

    #[test]
    fn netsh_no_interface_is_none() {
        assert!(parse_netsh_wlan_interfaces("There is no wireless interface on the system.\n").is_none());
        assert!(parse_netsh_wlan_interfaces("").is_none());
    }

    #[test]
    fn nmcli_active_network_and_escaped_ssid() {
        let text = "no:NeighborWiFi:WPA2:55\nyes:Home\\:WiFi:WPA2 WPA3:82\nno:Cafe:--:40\n";
        let info = parse_nmcli_wifi(text).unwrap();
        assert_eq!(info.ssid.as_deref(), Some("Home:WiFi"));
        assert_eq!(info.security(), WifiSecurity::Wpa2Wpa3);
        assert_eq!(info.signal_percent, Some(82));
        assert!(wifi_signal(&info).is_none());
    }

    #[test]
    fn nmcli_open_network() {
        let info = parse_nmcli_wifi("yes:FreeCafeWiFi:--:64\n").unwrap();
        assert_eq!(info.security(), WifiSecurity::Open);
        assert!(wifi_signal(&info).is_some());
        assert!(parse_nmcli_wifi("no:Other:WPA2:50\n").is_none());
    }

    #[test]
    fn classify_matrix() {
        assert_eq!(classify_wifi_security("WPA3-Personal", "CCMP"), WifiSecurity::Wpa3);
        assert_eq!(classify_wifi_security("WPA-Personal", "TKIP"), WifiSecurity::Wpa);
        assert_eq!(classify_wifi_security("WPA1 WPA2", ""), WifiSecurity::Wpa2);
        assert_eq!(classify_wifi_security("Open", "WEP"), WifiSecurity::Wep);
        assert_eq!(classify_wifi_security("802.1X", "CCMP"), WifiSecurity::Unknown);
    }
}
