//! Wi-Fi Guard (v0.3.0): guard assessment on top of [`crate::wifi`]
//! classification, plus public-Wi-Fi checklist and DNS guidance constants.
//! Mirrors `src/lib/wifi.ts` — keep both in sync.
//!
//! Honest scope: reading the *current* network needs the OS (netsh/nmcli,
//! see [`crate::wifi::current_wifi`]); a browser tab cannot. When the OS
//! source is unavailable the assessment is `Unknown`, never "safe".

use serde::{Deserialize, Serialize};
use suraksha_core::{AgentId, Signal, TargetKind};

use crate::wifi::{classify_wifi_security, WifiSecurity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardLevel {
    Danger,
    Warn,
    Ok,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WifiGuardAssessment {
    pub security: WifiSecurity,
    pub level: GuardLevel,
    pub label: String,
    pub hinglish: String,
    pub actions: Vec<String>,
}

/// Assess auth/encryption strings as Windows (`netsh`) or Linux (`nmcli`)
/// report them. Pure and fixture-testable.
pub fn assess_wifi(auth: &str, encryption: &str) -> WifiGuardAssessment {
    let security = classify_wifi_security(auth, encryption);
    let (level, label, hinglish, actions): (GuardLevel, &str, &str, Vec<&str>) = match security {
        WifiSecurity::Open => (
            GuardLevel::Danger,
            "Open network — koi password nahi",
            "Is Wi-Fi par koi taala nahi hai. Aas-paas wala koi bhi traffic dekhne ki koshish kar sakta hai, aur nakli hotspot (evil twin) banana bhi aasan hai.",
            vec![
                "Bank/UPI/shopping is network par mat karo — mobile data use karo.",
                "Zaruri ho to bharosemand VPN chalao aur sirf HTTPS wali sites kholo.",
                "Kaam khatm hote hi network Forget kar do.",
            ],
        ),
        WifiSecurity::Wep => (
            GuardLevel::Danger,
            "WEP — tuta hua purana taala",
            "WEP encryption saalon pehle tut chuki hai — password minutes me nikala ja sakta hai. Ise open network jaisa hi samjho.",
            vec![
                "Router settings me WPA2 ya WPA3 par badlo.",
                "Tab tak bank/UPI is network par mat karo.",
            ],
        ),
        WifiSecurity::Wpa => (
            GuardLevel::Warn,
            "WPA (purana) — kamzor hai",
            "Pehli peedhi ka WPA ab kamzor mana jata hai. WPA2/WPA3 par upgrade karna chahiye.",
            vec!["Router me WPA2-AES ya WPA3 chuno.", "Wi-Fi password 12+ characters rakho."],
        ),
        WifiSecurity::Wpa2 => (
            GuardLevel::Ok,
            "WPA2 — theek hai",
            "WPA2 aaj bhi surakshit mana jata hai, basharte password mazboot ho aur WPS band ho.",
            vec!["Password 12+ characters rakho.", "Router me WPS OFF rakho."],
        ),
        WifiSecurity::Wpa3 | WifiSecurity::Wpa2Wpa3 => (
            GuardLevel::Ok,
            "WPA3 — sabse mazboot",
            "WPA3 sabse naya aur mazboot Wi-Fi taala hai. Bas password mazboot rakho.",
            vec!["Password share mat karo.", "Router firmware update rakho."],
        ),
        WifiSecurity::Unknown => (
            GuardLevel::Unknown,
            "Pata nahi chal paya",
            "Network ki suraksha pehchani nahi gayi — isse safe mat samjho. OS ki Wi-Fi settings me security type dekho.",
            vec!["Settings me security type (WPA2/WPA3/Open) check karo."],
        ),
    };
    WifiGuardAssessment {
        security,
        level,
        label: label.to_string(),
        hinglish: hinglish.to_string(),
        actions: actions.iter().map(|s| s.to_string()).collect(),
    }
}

/// Brain signal for a dangerous/warn assessment; `None` when fine/unknown
/// (unknown is not evidence of danger, and never evidence of safety).
pub fn wifi_guard_signal(auth: &str, encryption: &str) -> Option<Signal> {
    let a = assess_wifi(auth, encryption);
    let (kind, severity, confidence) = match a.level {
        GuardLevel::Danger => ("wifi_open_or_wep", 80.0, 0.9),
        GuardLevel::Warn => ("wifi_weak_wpa", 45.0, 0.8),
        GuardLevel::Ok | GuardLevel::Unknown => return None,
    };
    Some(Signal {
        agent: AgentId::Firewall,
        kind: kind.to_string(),
        severity,
        confidence,
        evidence: format!("{} — {}", a.label, a.hinglish),
        target: None,
        target_kind: Some(TargetKind::Network),
    })
}

pub const PUBLIC_WIFI_CHECKLIST: &[&str] = &[
    "Network ka naam counter/staff se confirm kiya (nakli Free WiFi hotspot se bacho)",
    "Bank/UPI/shopping public Wi-Fi par nahi — mobile data use hoga",
    "Sirf HTTPS (taala) wali sites; browser warning aaye to aage nahi badhunga",
    "Bharosemand VPN ON hai (agar hai to)",
    "File/printer sharing aur discoverable mode OFF hai",
    "Kaam ke baad network Forget kar dunga",
];

pub const DNS_GUIDANCE: &[&str] = &[
    "DNS website ka naam IP me badalta hai — nakli DNS tumhe nakli site par bhej sakta hai.",
    "Ghar ke router me bharosemand DNS rakho: Cloudflare 1.1.1.1 ya Google 8.8.8.8.",
    "Browser me Secure DNS (DNS over HTTPS) ON karo.",
    "Public Wi-Fi ke login page (captive portal) par bank/Google ka password kabhi mat dalo.",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_network_is_danger_with_signal() {
        let a = assess_wifi("Open", "None");
        assert_eq!(a.level, GuardLevel::Danger);
        assert!(wifi_guard_signal("Open", "None").is_some());
    }

    #[test]
    fn wep_is_danger_even_when_auth_says_open() {
        // WEP networks report Authentication: Open / Cipher: WEP.
        assert_eq!(assess_wifi("Open", "WEP").level, GuardLevel::Danger);
    }

    #[test]
    fn wpa2_and_wpa3_are_ok_without_signal() {
        assert_eq!(assess_wifi("WPA2-Personal", "CCMP").level, GuardLevel::Ok);
        assert_eq!(assess_wifi("WPA3-Personal", "CCMP").level, GuardLevel::Ok);
        assert!(wifi_guard_signal("WPA2-Personal", "CCMP").is_none());
    }

    #[test]
    fn old_wpa_warns() {
        assert_eq!(assess_wifi("WPA-Personal", "TKIP").level, GuardLevel::Warn);
    }

    #[test]
    fn guidance_constants_present() {
        assert!(PUBLIC_WIFI_CHECKLIST.len() >= 5);
        assert!(DNS_GUIDANCE.iter().any(|s| s.contains("1.1.1.1")));
    }
}
