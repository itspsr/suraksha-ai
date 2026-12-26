//! The Brain: combine agent signals into one explainable risk score.
//! Mirrors src/lib/risk.ts exactly — keep both in sync.
//! Contract: docs/API_CONTRACTS.md. No agent acts on its own; only the
//! Brain decides allow / warn / block / quarantine. Never auto-delete.

pub mod platform;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentId {
    Scan,
    Realtime,
    Firewall,
    Web,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    File,
    Network,
    Web,
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub agent: AgentId,
    pub kind: String,
    /// 0..=100, agent's confidence-weighted severity.
    pub severity: f64,
    /// 0.0..=1.0
    pub confidence: f64,
    /// Human-readable evidence; never raw personal content.
    pub evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "targetKind")]
    pub target_kind: Option<TargetKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Safe,
    Suspicious,
    Dangerous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Warn,
    Block,
    Quarantine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// 0..=100
    pub score: u32,
    pub verdict: Verdict,
    pub action: Action,
    /// Plain-language reasons, strongest first.
    pub reasons: Vec<String>,
    pub signals: Vec<Signal>,
}

pub fn evaluate_risk(signals: Vec<Signal>) -> RiskAssessment {
    let clean: Vec<Signal> = signals
        .into_iter()
        .map(|mut s| {
            s.severity = s.severity.clamp(0.0, 100.0);
            s.confidence = s.confidence.clamp(0.0, 1.0);
            s
        })
        .collect();

    // Independent-evidence combination: 100 * (1 - Π(1 - c/100))
    let survival: f64 = clean
        .iter()
        .map(|s| 1.0 - (s.severity * s.confidence) / 100.0)
        .product();
    let mut score = (100.0 * (1.0 - survival)).round() as u32;

    // Hard floor: confirmed known-malware hash match.
    let confirmed = clean
        .iter()
        .any(|s| s.kind == "hash_match" && s.severity >= 95.0 && s.confidence >= 0.99);
    if confirmed {
        score = score.max(95);
    }

    let verdict = if score >= 70 {
        Verdict::Dangerous
    } else if score >= 30 {
        Verdict::Suspicious
    } else {
        Verdict::Safe
    };
    let is_file = clean.iter().any(|s| s.target_kind == Some(TargetKind::File));
    let action = match verdict {
        Verdict::Safe => Action::Allow,
        Verdict::Suspicious => Action::Warn,
        Verdict::Dangerous if is_file => Action::Quarantine,
        Verdict::Dangerous => Action::Block,
    };

    let mut ranked: Vec<&Signal> = clean.iter().collect();
    ranked.sort_by(|a, b| {
        (b.severity * b.confidence)
            .partial_cmp(&(a.severity * a.confidence))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut reasons: Vec<String> = ranked.iter().map(|s| s.evidence.clone()).collect();
    if reasons.is_empty() {
        reasons.push("No risk signals were found in this check.".to_string());
    }

    RiskAssessment { score, verdict, action, reasons, signals: clean }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(kind: &str, severity: f64, confidence: f64) -> Signal {
        Signal {
            agent: AgentId::Scan,
            kind: kind.into(),
            severity,
            confidence,
            evidence: "test".into(),
            target: None,
            target_kind: None,
        }
    }

    #[test]
    fn no_signals_is_safe() {
        let r = evaluate_risk(vec![]);
        assert_eq!(r.score, 0);
        assert_eq!(r.verdict, Verdict::Safe);
        assert_eq!(r.action, Action::Allow);
    }

    #[test]
    fn confirmed_hash_quarantines_file() {
        let mut s = sig("hash_match", 99.0, 0.999);
        s.target_kind = Some(TargetKind::File);
        let r = evaluate_risk(vec![s]);
        assert!(r.score >= 95);
        assert_eq!(r.verdict, Verdict::Dangerous);
        assert_eq!(r.action, Action::Quarantine);
    }

    #[test]
    fn weak_signals_combine_under_100() {
        let weak: Vec<Signal> = (0..20).map(|i| sig(&format!("h{i}"), 30.0, 0.5)).collect();
        let r = evaluate_risk(weak);
        assert!(r.score <= 100 && r.score > 30);
    }

    #[test]
    fn medium_signal_warns() {
        let r = evaluate_risk(vec![sig("x", 60.0, 0.8)]);
        assert_eq!(r.verdict, Verdict::Suspicious);
        assert_eq!(r.action, Action::Warn);
    }
}
