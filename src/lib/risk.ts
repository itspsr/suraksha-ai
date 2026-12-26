/**
 * The Brain: combine agent signals into one explainable risk score.
 * Mirrors crates/suraksha-core (Rust) exactly — keep both in sync.
 * See docs/API_CONTRACTS.md.
 */
export type AgentId = "scan" | "realtime" | "firewall" | "web" | "ai";
export type Verdict = "Safe" | "Suspicious" | "Dangerous";
export type Action = "allow" | "warn" | "block" | "quarantine";

export interface Signal {
  agent: AgentId;
  kind: string;
  severity: number; // 0..100
  confidence: number; // 0..1
  evidence: string;
  target?: string;
  targetKind?: "file" | "network" | "web" | "text";
}

export interface RiskAssessment {
  score: number; // 0..100
  verdict: Verdict;
  action: Action;
  reasons: string[];
  signals: Signal[];
}

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

export function evaluateRisk(signals: Signal[]): RiskAssessment {
  const clean = signals.map((s) => ({
    ...s,
    severity: clamp(s.severity, 0, 100),
    confidence: clamp(s.confidence, 0, 1),
  }));

  // Independent-evidence combination: 100 * (1 - Π(1 - c/100))
  let survival = 1;
  for (const s of clean) survival *= 1 - (s.severity * s.confidence) / 100;
  let score = Math.round(100 * (1 - survival));

  // Hard floor: confirmed known-malware hash match.
  const confirmed = clean.some(
    (s) => s.kind === "hash_match" && s.severity >= 95 && s.confidence >= 0.99,
  );
  if (confirmed) score = Math.max(score, 95);

  const verdict: Verdict = score >= 70 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe";
  const isFile = clean.some((s) => s.targetKind === "file");
  const action: Action =
    verdict === "Safe" ? "allow" : verdict === "Suspicious" ? "warn" : isFile ? "quarantine" : "block";

  const reasons = [...clean]
    .sort((a, b) => b.severity * b.confidence - a.severity * a.confidence)
    .map((s) => s.evidence);

  if (reasons.length === 0) reasons.push("No risk signals were found in this check.");
  return { score, verdict, action, reasons, signals: clean };
}

/** Local, on-device scam-text heuristics (Phase 1 preview of Agent 4/5).
 *  Rules only — no cloud, no AI claim. English + Hindi/Hinglish patterns. */
export function checkScamText(text: string): RiskAssessment {
  const t = text.toLowerCase();
  const signals: Signal[] = [];
  const add = (kind: string, severity: number, confidence: number, evidence: string) =>
    signals.push({ agent: "web", kind, severity, confidence, evidence, targetKind: "text" });

  if (/\b(otp|one[- ]time password|pin|cvv)\b/.test(t) && /(share|bata|bhejo|send|enter|dalo|bataye|de do)/.test(t))
    add("otp_request", 90, 0.9, "OTP/PIN maanga ja raha hai — bank ya koi bhi company kabhi OTP nahi maangti.");
  if (/(kyc|account (band|block|freeze|close)|khata band|sim band|bijli|electricity).{0,40}(turant|immediately|abhi|24 ghante|today|aaj hi)/.test(t) || /(turant|immediately).{0,40}(kyc|verify|update)/.test(t))
    add("urgency_threat", 75, 0.8, "Dhamki + jaldi karne ka pressure hai — ye scam ka sabse common pattern hai.");
  if (/(collect request|upi.{0,20}(approve|accept|pin)|paise (pane|milne) ke liye.{0,20}(pin|approve))/.test(t))
    add("upi_collect", 85, 0.85, "UPI par paise *pane* ke liye PIN/approve kabhi nahi lagta — ye paise bhejne ki request lagti hai.");
  if (/(lottery|inaam|prize|jeeta|won|gift).{0,40}(claim|fee|charge|bhejo|pay)/.test(t))
    add("prize_fee", 80, 0.8, "Inaam/lottery ke naam par pehle paise maange ja rahe hain — classic advance-fee scam.");
  if (/(anydesk|teamviewer|screen share|quicksupport)/.test(t))
    add("remote_access", 85, 0.85, "Remote-access app (AnyDesk/TeamViewer) install karne ko kaha ja raha hai — isse phone/PC ka control mil jata hai.");
  const urls = t.match(/https?:\/\/[^\s]+|www\.[^\s]+/g) ?? [];
  for (const u of urls) {
    const a = checkUrl(u.startsWith("http") ? u : `https://${u}`);
    signals.push(...a.signals);
  }
  if (/(bit\.ly|tinyurl|cutt\.ly|rb\.gy|shorturl)/.test(t))
    add("short_link", 55, 0.7, "Chhota (shortened) link hai — asli website chhupi hui hai, kholne se pehle check karo.");
  return evaluateRisk(signals);
}

/** Local URL heuristics (Phase 1 preview of Agent 4). Not a Safe Browsing verdict. */
export function checkUrl(raw: string): RiskAssessment {
  const signals: Signal[] = [];
  const add = (kind: string, severity: number, confidence: number, evidence: string) =>
    signals.push({ agent: "web", kind, severity, confidence, evidence, target: raw, targetKind: "web" });
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    add("invalid_url", 40, 0.6, "Ye sahi web address nahi lag raha.");
    return evaluateRisk(signals);
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== "https:") add("no_https", 45, 0.8, "Website HTTPS (taala 🔒) par nahi hai — password/OTP mat dalo.");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add("ip_host", 70, 0.85, "Website ka naam nahi, seedha IP number hai — bank/company aise link nahi bhejti.");
  if (host.includes("xn--")) add("punycode", 70, 0.85, "Domain me chhupa hua nakli akshar (punycode) hai — asli site jaisa dikhne ki koshish.");
  if (url.username) add("at_trick", 75, 0.9, "Link me '@' wala trick hai — asli website '@' ke baad wali hai.");
  const brands = ["sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "amazon", "flipkart", "irctc", "uidai", "aadhaar"];
  const official: Record<string, string[]> = {
    sbi: ["sbi.co.in", "onlinesbi.sbi"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"],
    axis: ["axisbank.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"],
    amazon: ["amazon.in", "amazon.com"], flipkart: ["flipkart.com"], irctc: ["irctc.co.in"],
    uidai: ["uidai.gov.in"], aadhaar: ["uidai.gov.in"], gpay: ["pay.google.com", "google.com"],
  };
  for (const b of brands) {
    if (host.includes(b) && !(official[b] ?? []).some((d) => host === d || host.endsWith(`.${d}`))) {
      add("lookalike_brand", 85, 0.9, `Domain me '${b}' naam hai lekin ye uski official website nahi lagti — nakli (look-alike) site ho sakti hai.`);
      break;
    }
  }
  if ((host.match(/-/g) ?? []).length >= 3) add("many_hyphens", 35, 0.6, "Domain me bahut saare '-' hain — nakli sites me ye aam hai.");
  return evaluateRisk(signals);
}

/** Password strength, computed locally; the password is never stored or sent. */
export function passwordStrength(pw: string): { score: number; label: string; tips: string[] } {
  const tips: string[] = [];
  if (!pw) return { score: 0, label: "—", tips: [] };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const bits = pw.length * Math.log2(Math.max(pool, 1));
  if (pw.length < 12) tips.push("Kam se kam 12–16 characters rakho.");
  if (!/[^A-Za-z0-9]/.test(pw)) tips.push("Ek symbol (!@#) jodo.");
  if (/^(.)\1+$/.test(pw) || /1234|abcd|password|qwerty/i.test(pw)) tips.push("Ye pattern bahut common hai — badlo.");
  const score = Math.round(clamp((bits / 100) * 100, 0, 100));
  const label = bits < 40 ? "Kamzor (weak)" : bits < 65 ? "Theek-thaak (fair)" : bits < 90 ? "Mazboot (strong)" : "Bahut mazboot";
  return { score, label, tips };
}
