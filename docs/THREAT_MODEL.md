# Threat model (summary)

**Assets:** user files, credentials, UPI/banking sessions, the app's own
integrity (a disabled antivirus is worse than none — it gives false safety).

**Adversaries:** commodity malware, ransomware, phishing/scam operators
(incl. Hindi/UPI scams), malicious websites, prompt-injection content aimed
at the AI explainer, and tampering with SurakshaAI itself.

**Trust boundaries**
- Scanned files/pages/messages: fully untrusted data. Parsed in the core
  service with size/time limits; never executed; instructions inside them
  are data, never commands (Agent 5 rule).
- UI: unprivileged. All privileged work goes through authenticated IPC.
- Cloud: optional, hash-only by default, TLS, rate-limit + licence aware
  (Safe Browsing / VirusTotal terms). No personal file upload without consent.
- Updates: signature-verified before apply; rollback on failure.

**Key mitigations:** least privilege, no kernel driver in v1, Defender stays
on, quarantine-before-delete, user confirmation for destructive actions,
tamper protection for settings/quarantine, dependency audit (`cargo audit`,
`npm audit`) in CI, no hardcoded secrets.

**Honest limits:** user-mode monitoring can be evaded by kernel-level
malware; heuristic/ML verdicts can false-positive (hence warn/quarantine,
never silent delete); deepfake detection is probabilistic and will say so.
