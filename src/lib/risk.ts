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
  if (/(digital arrest|डिजिटल अरेस्ट)/.test(t) || /(cbi|narcotics|सीबीआई|पुलिस|police officer).{0,60}(arrest|giraftar|गिरफ्तार|warrant|money laundering|video call|case)/.test(t) || /(arrest warrant|giraftari|गिरफ्तारी).{0,40}(video call|phone|call par|skype|whatsapp)/.test(t))
    add("digital_arrest", 92, 0.9, "Digital arrest jaisi koi cheez kanoon me nahi hoti — police/CBI video call par giraftar nahi karti aur paise nahi maangti. Call kaato.");
  if (/(courier|parcel|पार्सल|customs|कस्टम|fedex|dhl|india post).{0,70}(seized|drugs|illegal|pakda|roka gaya|clearance|customs duty|fee|charge|aadhaar.*parcel|parcel.*aadhaar)/.test(t))
    add("courier_customs", 85, 0.85, "Courier/customs ke naam par parcel rokne aur fee maangne wala pattern hai — asli customs aise phone par paise nahi maangta.");
  if (/(work from home|ghar baithe|घर बैठे|part[- ]?time job|online job|naukri|नौकरी|youtube task|telegram task|like.{0,20}subscribe task|task complete).{0,70}(earn|kamai|कमाई|per day|roz|₹|rs\.?|deposit|registration fee|joining fee)/.test(t) || /(job|naukri).{0,40}(registration fee|joining fee|security deposit)/.test(t))
    add("job_task_fraud", 85, 0.85, "Job/task ke naam par pehle deposit ya fee, ya roz ki pakki kamai ka waada — ye task-fraud pattern hai. Asli naukri paise nahi maangti.");
  if (/(stock tip|trading group|investment group|whatsapp group|telegram group|share market|ipo allotment|nivesh|निवेश).{0,70}(join|guaranteed|return|profit|double|deposit|app download)/.test(t) || /(guaranteed return|pakka munafa|paisa double|पैसा डबल|गारंटी.*रिटर्न|double money)/.test(t))
    add("investment_group", 85, 0.85, "Investment/trading group me guaranteed return ya paisa double ka waada hai — SEBI-registered salahkar bhi return ki guarantee nahi de sakta.");
  if (/(trai|telecom regulatory|sim (band|block|deactivat)|number (band|block) ho|mobile number.{0,30}(band|disconnect))/.test(t) && /(turant|abhi|2 ghante|24 ghante|press 9|9 dabao|officer se baat|verify)/.test(t))
    add("trai_sim_threat", 88, 0.88, "TRAI/SIM band karne ki dhamki wala pattern hai — TRAI aam logo ko SIM band karne ki call nahi karta. Call kaato, number Chakshu (sancharsaathi.gov.in) par report karo.");
  if (/(bank (officer|manager|se bol|ki taraf)|main.{0,20}bank se|reserve bank|rbi officer)/.test(t) && /(otp|pin|cvv|card number|kyc|account (band|freeze|block)|reward point)/.test(t))
    add("bank_officer_call", 90, 0.9, "Bank officer bankar OTP/PIN/CVV ya KYC ki jaankari maangi ja rahi hai — bank kabhi phone par ye nahi maangta. Call kaato, card ke peeche wale number par khud call karo.");
  if (/(call forward|forwarding (on|activate|chalu)|\*21\*|##002#)/.test(t))
    add("call_forwarding_trick", 85, 0.85, "Call forwarding chalu karne ko kaha ja raha hai — isse tumhari calls/OTP thag ke paas jayengi. Aisa code kabhi mat dalo.");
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

/** Parsed UPI payment payload (e.g. from a QR code / upi://pay link).
 *  Local parsing only — nothing is sent anywhere, and this never initiates
 *  a payment. Warnings are heuristics, not proof of fraud. */
export interface UpiPayload {
  isUpi: boolean;
  payeeVpa?: string; // pa — payee virtual payment address, e.g. name@okhdfc
  payeeName?: string; // pn
  amount?: number; // am — prefilled amount in INR, if present
  currency?: string; // cu
  note?: string; // tn
  raw: string;
  warnings: string[];
  assessment: RiskAssessment;
}

const COLLECT_LANGUAGE =
  /(refund|cashback|collect|receive|claim|prize|inaam|jeeta|won|lottery|reward|paise (pane|milne|lene)|paisa (pane|milne)|वापसी|इनाम)/i;
const BRAND_WORDS =
  /\b(sbi|hdfc|icici|axis|paytm|phonepe|google pay|gpay|amazon|flipkart|irctc|uidai|aadhaar|bank|govt|government|sarkar|police|customs|electricity|bijli)\b/i;

export function parseUpiPayload(text: string): UpiPayload {
  const raw = text.trim();
  const match = raw.match(/upi:\/\/[^\s]+/i);
  if (!match) {
    return { isUpi: false, raw, warnings: [], assessment: evaluateRisk([]) };
  }
  const signals: Signal[] = [];
  const add = (kind: string, severity: number, confidence: number, evidence: string) =>
    signals.push({ agent: "web", kind, severity, confidence, evidence, targetKind: "text" });

  let params = new URLSearchParams();
  try {
    params = new URL(match[0]).searchParams;
  } catch {
    add("upi_unparseable", 60, 0.7, "UPI link sahi se padha nahi ja raha — aise QR/link par payment mat karo.");
    const assessment = evaluateRisk(signals);
    return { isUpi: true, raw, warnings: assessment.reasons, assessment };
  }

  const payeeVpa = params.get("pa")?.trim() || undefined;
  const payeeName = params.get("pn")?.trim() || undefined;
  const note = params.get("tn")?.trim() || undefined;
  const currency = params.get("cu")?.trim() || undefined;
  const amountRaw = params.get("am")?.trim();
  const amount = amountRaw !== undefined && amountRaw !== "" ? Number(amountRaw) : undefined;

  if (!payeeVpa) {
    add("upi_missing_payee", 65, 0.8, "UPI link me paise pane wale ki ID (pa) hi nahi hai — aisa QR bharosemand nahi hai.");
  } else if (!/^[\w.\-+]{2,}@[a-zA-Z][\w.\-]*$/.test(payeeVpa)) {
    add("upi_bad_vpa", 70, 0.85, `Payee ID '${payeeVpa}' sahi UPI ID (name@bank) jaisi nahi lagti.`);
  }

  if (amount !== undefined && Number.isFinite(amount) && amount > 0) {
    add(
      "upi_amount_prefilled", 45, 0.75,
      `Amount pehle se ₹${amount} bhara hua hai. PIN dalne se paise aapke account se JAYENGE — amount aur pane wale ka naam khud check karo.`,
    );
  } else if (amountRaw) {
    add("upi_bad_amount", 55, 0.7, "UPI link me amount sahi number nahi hai — payment mat karo.");
  }

  // Collect-request language: money "coming to you" never needs a PIN/approval.
  const surrounding = `${note ?? ""} ${payeeName ?? ""} ${raw.replace(match[0], "")}`;
  if (COLLECT_LANGUAGE.test(surrounding)) {
    add(
      "upi_collect_language", 88, 0.88,
      "Refund/inaam/paise pane ki baat ke saath UPI link hai — paise pane ke liye PIN ya approve kabhi nahi lagta, isse paise jate hain.",
    );
  }

  // Payee name vs VPA mismatch-ish: name tokens should usually echo in the VPA
  // local part. Skip numeric (phone-number) VPAs, which legitimately differ.
  if (payeeName && payeeVpa?.includes("@")) {
    const local = payeeVpa.split("@")[0].toLowerCase().replace(/[^a-z0-9]/g, "");
    const tokens = payeeName.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 3);
    const numericVpa = /^\d+$/.test(local);
    if (!numericVpa && tokens.length > 0 && !tokens.some((w) => local.includes(w))) {
      const brandClaim = BRAND_WORDS.test(payeeName);
      add(
        "upi_name_vpa_mismatch", brandClaim ? 80 : 55, brandClaim ? 0.85 : 0.6,
        brandClaim
          ? `Naam '${payeeName}' kisi bank/company jaisa hai lekin UPI ID '${payeeVpa}' usse match nahi karti — nakli naam ho sakta hai.`
          : `Pane wale ka naam '${payeeName}' UPI ID '${payeeVpa}' se match nahi karta — payment se pehle phone karke confirm karo.`,
      );
    }
  }

  const assessment = evaluateRisk(signals);
  return {
    isUpi: true,
    payeeVpa,
    payeeName,
    amount: amount !== undefined && Number.isFinite(amount) ? amount : undefined,
    currency,
    note,
    raw,
    warnings: signals.map((s) => s.evidence),
    assessment,
  };
}

export type QrKind = "upi" | "url" | "text" | "empty";

export interface QrCheck {
  kind: QrKind;
  upi?: UpiPayload;
  assessment: RiskAssessment;
}

/** Check a decoded QR payload (or any pasted string): UPI, URL, or plain text. */
export function checkQrPayload(text: string): QrCheck {
  const t = text.trim();
  if (!t) return { kind: "empty", assessment: evaluateRisk([]) };
  if (/upi:\/\//i.test(t)) {
    const upi = parseUpiPayload(t);
    // Also run scam-text rules on any surrounding message text.
    const extra = checkScamText(t.replace(/upi:\/\/[^\s]+/gi, "")).signals;
    return { kind: "upi", upi, assessment: evaluateRisk([...upi.assessment.signals, ...extra]) };
  }
  if (/^https?:\/\/\S+$/i.test(t) || /^www\.\S+$/i.test(t)) {
    return { kind: "url", assessment: checkUrl(t.startsWith("www.") ? `https://${t}` : t) };
  }
  return { kind: "text", assessment: checkScamText(t) };
}

/**
 * Call Scam Shield: analyse a pasted caller script / what the caller said.
 * This does NOT listen to or intercept calls — no app/browser can do that
 * honestly here. It reuses the scam-text Brain plus call-specific patterns
 * (stay-on-line, secrecy, video-call custody, press-a-key routing).
 */
export function checkCallScript(text: string): RiskAssessment {
  const t = text.toLowerCase();
  const extra: Signal[] = [];
  const add = (kind: string, severity: number, confidence: number, evidence: string) =>
    extra.push({ agent: "web", kind, severity, confidence, evidence, targetKind: "text" });
  if (/(call (mat kaato|disconnect mat|cut mat)|line par (raho|bane raho)|stay on (the )?(line|call)|phone mat rakho)/.test(t))
    add("call_stay_on_line", 78, 0.85, "'Call mat kaato, line par raho' kaha ja raha hai — thag tumhe sochne/verify karne ka mauka nahi dena chahta. Call kaatna hi sahi hai.");
  if (/(kisi ko mat bata|ghar walo ko mat|secret rakho|confidential hai|don't tell)/.test(t))
    add("call_secrecy", 75, 0.85, "'Kisi ko mat batao' kaha ja raha hai — asli adhikari/bank aisa kabhi nahi kehta. Ghar walo ko batao.");
  if (/(video call (par|me) (raho|aao)|camera on (rakho|karo)|skype par|whatsapp video)/.test(t) && /(police|cbi|officer|arrest|case|customs|inspector)/.test(t))
    add("call_video_custody", 90, 0.9, "Video call par 'hirasat' jaisa mahaul banaya ja raha hai — ye digital-arrest scam hai. Call kaato, 1930 par report karo.");
  if (/(press 9|9 dabao|press 1|1 dabao|ivr|extension number)/.test(t) && /(trai|sim|bank|customs|police|officer|parcel)/.test(t))
    add("call_ivr_routing", 65, 0.75, "IVR jaisa 'number dabao' wala setup hai taaki call asli lage — nakli call centre me ye aam hai.");
  if (/(safe account|surakshit account|verification account|escrow|refundable deposit|security deposit).{0,50}(transfer|bhejo|bhej do|send|jama)/.test(t) || /(paise|amount|rakam).{0,40}(safe account|verification ke liye).{0,30}(bhejo|transfer)/.test(t))
    add("call_safe_account", 92, 0.92, "'Safe/verification account' me paise bhejne ko kaha ja raha hai — aisa koi account nahi hota, paise seedha thag ko jayenge.");
  const base = checkScamText(text);
  const seen = new Set(base.signals.map((s) => s.kind));
  return evaluateRisk([...base.signals, ...extra.filter((s) => !seen.has(s.kind))]);
}
