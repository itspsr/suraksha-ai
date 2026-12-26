/**
 * SurakshaAI v0.4.0 — Agent A: Scam/India features 1–10 + AI/Smart 31–40.
 *
 * HONESTY RULES for this whole file:
 * - Everything here is local, deterministic rules/data. There is NO cloud
 *   lookup, NO national scam-number database, NO LLM, and NO voice/deepfake
 *   detection model. Where a feature can only guide or heuristic-check,
 *   the comments and returned text say so plainly.
 * - Risk scoring reuses the Brain in ./risk (evaluateRisk) so verdicts stay
 *   consistent with the rest of the app.
 */
import {
  checkScamText,
  checkUrl,
  evaluateRisk,
  parseUpiPayload,
  type RiskAssessment,
  type Signal,
} from "./risk";

const sig = (
  kind: string,
  severity: number,
  confidence: number,
  evidence: string,
): Signal => ({ agent: "web", kind, severity, confidence, evidence, targetKind: "text" });

/* ======================================================================
 * Feature 1 — Scam number checker
 * Local heuristics + a user-reported list passed in by the caller.
 * There is NO bundled national database; the seed list below is EMPTY on
 * purpose. Do not fill it with invented numbers.
 * ==================================================================== */

/** Intentionally empty: we have no verified national scam-number database.
 *  The UI should persist numbers the *user* reports and pass them in via
 *  `userReported`. Labelling this as anything else would be a fake claim. */
export const SAMPLE_REPORTED_NUMBERS: readonly string[] = [];
export const REPORTED_LIST_LABEL =
  "Ye list sirf aapke khud report kiye hue number hain — koi national database nahi hai.";

export type NumberKind =
  | "official-helpline"
  | "indian-mobile"
  | "tollfree-1800"
  | "chargeable-1860"
  | "telemarketing-140"
  | "transactional-160"
  | "landline-ish"
  | "international"
  | "short-code"
  | "invalid";

export interface ScamNumberResult {
  input: string;
  /** Digits with leading + for international, e.g. +919876543210. */
  normalized: string;
  kind: NumberKind;
  assessment: RiskAssessment;
  notes: string[];
}

/** Normalise an Indian/international number for comparison. Returns "" if
 *  there are no digits at all. */
export function normalizePhoneNumber(raw: string): string {
  const trimmed = raw.trim();
  const hasPlus = trimmed.startsWith("+");
  let digits = trimmed.replace(/\D/g, "");
  if (!digits) return "";
  if (hasPlus) return `+${digits}`;
  if (digits.startsWith("0091")) digits = digits.slice(2); // 0091… -> 91…
  if (digits.length === 12 && digits.startsWith("91")) return `+${digits}`;
  if (digits.length === 11 && digits.startsWith("0")) return `+91${digits.slice(1)}`;
  if (digits.length === 10 && /^[6-9]/.test(digits)) return `+91${digits}`;
  return digits;
}

const OFFICIAL_HELPLINES: Record<string, string> = {
  "1930": "1930 National Cyber Crime helpline hai — paisa gaya ho to turant yahi call karo.",
  "112": "112 national emergency number hai.",
  "100": "100 police emergency number hai (kai rajyon me 112 se judta hai).",
};

const IMPERSONATION_CONTEXT =
  /\b(trai|bank|rbi|reserve bank|police|cbi|customs|income tax|electricity board|bijli vibhag|sim band|account band|kyc)\b/i;

export function checkScamNumber(
  raw: string,
  opts: { context?: string; userReported?: readonly string[] } = {},
): ScamNumberResult {
  const normalized = normalizePhoneNumber(raw);
  const signals: Signal[] = [];
  const notes: string[] = [];
  const bare = normalized.replace(/^\+91/, "").replace(/^\+/, "");

  if (OFFICIAL_HELPLINES[bare] && !normalized.startsWith("+")) {
    notes.push(OFFICIAL_HELPLINES[bare]);
    return { input: raw, normalized, kind: "official-helpline", assessment: evaluateRisk([]), notes };
  }

  // User-reported list (the only "database" — the user's own reports).
  const reported = (opts.userReported ?? []).map(normalizePhoneNumber);
  if (normalized && reported.includes(normalized)) {
    signals.push(sig("user_reported_number", 88, 0.9,
      "Ye number aapki khud ki report ki hui list me hai — is par bharosa mat karo."));
  }

  let kind: NumberKind = "invalid";
  const isIndian = normalized.startsWith("+91");
  const indianBody = isIndian ? normalized.slice(3) : "";

  if (normalized.startsWith("+") && !isIndian) {
    kind = "international";
    signals.push(sig("international_number", 40, 0.6,
      "Ye videshi (international) number hai. Rishtedaar/NRI ho sakta hai, lekin bank/TRAI/police ke naam par aaye to lagbhag pakka scam hai — Indian adhikari videshi number se call nahi karte."));
  } else if (isIndian && /^[6-9]\d{9}$/.test(indianBody)) {
    kind = "indian-mobile";
    notes.push("Aam Indian mobile number jaisa lagta hai. Number sahi dikhne se caller asli nahi ho jata — number spoof bhi ho sakta hai.");
  } else if (/^1800\d{6,7}$/.test(bare)) {
    kind = "tollfree-1800";
    notes.push("1800 toll-free series hai. Phir bhi number card/website par chhape official number se mila kar dekho — display number nakli ho sakta hai.");
  } else if (/^1860\d{6,7}$/.test(bare)) {
    kind = "chargeable-1860";
    signals.push(sig("chargeable_1860", 45, 0.65,
      "1860 series par call ka paisa lagta hai. Bank helpline ke naam par aisa number diya gaya ho to pehle official website/card se verify karo."));
  } else if (/^140\d{7,8}$/.test(bare)) {
    kind = "telemarketing-140";
    signals.push(sig("telemarketing_140", 50, 0.8,
      "140 series TRAI ke registered telemarketing calls ke liye hai — ye koi bank/police ki call nahi hai, sales/promotion call hai."));
  } else if (/^160\d{7,8}$/.test(bare)) {
    kind = "transactional-160";
    notes.push("160 series service/transactional calls (bank alerts, OTP calls jaisi) ke liye rakhi gayi hai. Phir bhi OTP/PIN phone par kabhi mat batao.");
  } else if (/^\d{3,6}$/.test(bare)) {
    kind = "short-code";
    notes.push("Chhota code number hai (helpline/service code jaisa). Paise/OTP maange to scam samjho.");
  } else if (/^\d{10,11}$/.test(bare)) {
    kind = "landline-ish";
    notes.push("Landline/STD wala number lagta hai. Asli hai ya nahi, ye sirf number se pata nahi chalta.");
  } else {
    kind = "invalid";
    signals.push(sig("invalid_number", 55, 0.7,
      "Ye number sahi phone number jaisa nahi lag raha (digits kam/zyada hain)."));
  }

  // Fake-looking digit patterns (vanity numbers exist, so keep this weak).
  if (/^(\d)\1{9}$/.test(bare) || bare === "1234567890" || bare === "0123456789") {
    signals.push(sig("fake_digit_pattern", 50, 0.65,
      "Number me ek hi ank baar-baar / seedha sequence hai — aise number aksar nakli ya test number hote hain."));
  }

  // Context: what the caller claimed. Impersonation + wrong number type is
  // the strongest local signal we honestly have.
  const context = opts.context ?? "";
  if (context && IMPERSONATION_CONTEXT.test(context)) {
    if (kind === "international") {
      signals.push(sig("impersonation_international", 92, 0.92,
        "Videshi number se bank/TRAI/police/customs bankar call — ye lagbhag pakka scam hai. Call kaato."));
    } else if (kind === "indian-mobile") {
      signals.push(sig("impersonation_personal_mobile", 78, 0.8,
        "Bank/TRAI/police ke naam par personal mobile number se call aayi hai. Call kaato aur official number par khud call karke verify karo."));
    }
    // Reuse the scam-text Brain on whatever the caller said.
    signals.push(...checkScamText(context).signals);
  }

  if (signals.length === 0) {
    notes.push("Is number par koi local red flag nahi mila — iska matlab ye nahi ki caller asli hai. OTP/PIN kabhi mat batao.");
  }
  return { input: raw, normalized, kind, assessment: evaluateRisk(signals), notes };
}

/* ======================================================================
 * Feature 2 — Fake app detector
 * Compares app name / package id / developer against known bank & UPI
 * brands. Official package ids below are the long-standing Play Store ids;
 * they can change over time, so treat "exact match" as reassuring, not
 * proof, and "brand name but different package" as the real red flag.
 * ==================================================================== */

interface KnownBrand {
  brand: string;
  tokens: string[];
  officialPackages: string[];
  developerTokens: string[];
}

export const KNOWN_APP_BRANDS: KnownBrand[] = [
  { brand: "SBI / YONO", tokens: ["sbi", "yono"], officialPackages: ["com.sbi.lotusintouch", "com.sbi.SBIFreedomPlus"], developerTokens: ["state bank", "sbi"] },
  { brand: "HDFC Bank", tokens: ["hdfc"], officialPackages: ["com.snapwork.hdfc"], developerTokens: ["hdfc"] },
  { brand: "ICICI / iMobile", tokens: ["icici", "imobile"], officialPackages: ["com.csam.icici.bank.imobile"], developerTokens: ["icici"] },
  { brand: "Axis Bank", tokens: ["axis"], officialPackages: ["com.axis.mobile"], developerTokens: ["axis"] },
  { brand: "Paytm", tokens: ["paytm"], officialPackages: ["net.one97.paytm"], developerTokens: ["one97", "paytm"] },
  { brand: "PhonePe", tokens: ["phonepe"], officialPackages: ["com.phonepe.app"], developerTokens: ["phonepe"] },
  { brand: "Google Pay", tokens: ["gpay", "googlepay"], officialPackages: ["com.google.android.apps.nbu.paisa.user"], developerTokens: ["google"] },
  { brand: "Amazon", tokens: ["amazon"], officialPackages: ["in.amazon.mShop.android.shopping", "com.amazon.mShop.android.shopping"], developerTokens: ["amazon"] },
  { brand: "BHIM UPI", tokens: ["bhim"], officialPackages: ["in.org.npci.upeapp"], developerTokens: ["npci", "national payments"] },
  { brand: "WhatsApp", tokens: ["whatsapp"], officialPackages: ["com.whatsapp"], developerTokens: ["whatsapp", "meta"] },
];

/** Fold common look-alike substitutions: 0->o, 1->l, 3->e, 5->s, rn->m. */
export function foldLookalike(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, "")
    .replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e")
    .replace(/5/g, "s").replace(/rn/g, "m");
}

function levenshtein(a: string, b: string): number {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[a.length][b.length];
}

/** 0..1 similarity of a folded candidate word against a brand token. */
export function brandSimilarity(candidate: string, token: string): number {
  const c = foldLookalike(candidate);
  const t = foldLookalike(token);
  if (!c || !t) return 0;
  if (c === t || c.includes(t)) return 1;
  const dist = levenshtein(c, t);
  return Math.max(0, 1 - dist / Math.max(c.length, t.length));
}

export interface FakeAppResult {
  assessment: RiskAssessment;
  matchedBrand?: string;
  officialPackage: boolean;
  notes: string[];
}

export function checkFakeApp(input: {
  name: string;
  packageId?: string;
  developer?: string;
  /** Where the app came from, if known. */
  source?: "play-store" | "app-store" | "apk-link" | "whatsapp" | "unknown";
}): FakeAppResult {
  const signals: Signal[] = [];
  const notes: string[] = [];
  const nameFolded = foldLookalike(input.name);
  const pkg = (input.packageId ?? "").trim();
  const pkgFolded = foldLookalike(pkg);
  let matchedBrand: string | undefined;
  let officialPackage = false;

  for (const b of KNOWN_APP_BRANDS) {
    if (pkg && b.officialPackages.some((p) => p.toLowerCase() === pkg.toLowerCase())) {
      officialPackage = true;
      matchedBrand = b.brand;
      notes.push(`Package id ${b.brand} ke official app se match karta hai. Phir bhi Play Store/App Store se hi install rakho.`);
      break;
    }
  }

  if (!officialPackage) {
    for (const b of KNOWN_APP_BRANDS) {
      const nameHit = b.tokens.some((t) => nameFolded.includes(foldLookalike(t)));
      const pkgHit = pkg !== "" && b.tokens.some((t) => pkgFolded.includes(foldLookalike(t)));
      // Near-miss spelling of the brand in the app name, e.g. "Paytrn", "HDFC8ank".
      const words = input.name.split(/[^A-Za-z0-9]+/).filter(Boolean);
      const nearMiss = words.some((w) =>
        b.tokens.some((t) => { const s = brandSimilarity(w, t); return s >= 0.75 && s < 1; }));
      if (nameHit || pkgHit) {
        matchedBrand = b.brand;
        signals.push(sig("brand_name_unofficial_package", 85, 0.85,
          `App ke naam/package me '${b.brand}' hai lekin package id official app se match nahi karta${pkg ? ` (${pkg})` : ""} — nakli app ho sakta hai. Bank app sirf official store se, developer ka naam check karke install karo.`));
        break;
      }
      if (nearMiss) {
        matchedBrand = b.brand;
        signals.push(sig("brand_lookalike_spelling", 75, 0.8,
          `App ka naam '${b.brand}' se milta-julta hai lekin spelling thodi alag hai — nakli app aksar aisi hi chaal chalte hain.`));
        break;
      }
    }
  }

  if (matchedBrand && input.developer && !officialPackage) {
    const brand = KNOWN_APP_BRANDS.find((b) => b.brand === matchedBrand);
    const dev = input.developer.toLowerCase();
    if (brand && !brand.developerTokens.some((t) => dev.includes(t))) {
      signals.push(sig("developer_mismatch", 70, 0.8,
        `Developer '${input.developer}' hai, ${matchedBrand} ka official developer nahi lagta.`));
    }
  }

  if (/(kyc|reward|loan approval|free money|earn money|customer care|helpline)/i.test(input.name) && matchedBrand) {
    signals.push(sig("brand_plus_lure_words", 70, 0.8,
      "Bank/UPI naam ke saath KYC/reward/loan jaisi lalach wali baat hai — asli bank app ke naam me aisa nahi hota."));
  }

  if (input.source === "apk-link" || input.source === "whatsapp") {
    signals.push(sig("sideloaded_apk", 85, 0.9,
      "App APK link/WhatsApp se aaya hai. Bank/UPI app kabhi aise mat install karo — sirf Play Store/App Store se lo."));
  }

  if (signals.length === 0 && !officialPackage) {
    notes.push("Kisi jaane-maane bank/UPI brand ki nakal nahi dikhi. Ye guarantee nahi hai — developer, downloads aur reviews khud check karo.");
  }
  return { assessment: evaluateRisk(signals), matchedBrand, officialPackage, notes };
}

/* ======================================================================
 * Feature 4 — Job / investment scam calculator
 * Pure maths: annualises the promised return and compares it with
 * realistic benchmarks (FD ~6–7.5%/yr, long-term equity ~10–12%/yr,
 * neither guaranteed). It cannot verify any scheme — it shows why the
 * promised number itself is the red flag.
 * ==================================================================== */

export interface InvestmentOfferResult {
  valid: boolean;
  profitInr: number;
  returnPercent: number;
  /** Simple (non-compounded) annualised return %. */
  annualisedSimplePercent: number;
  /** Compounded annualised return % (capped for display sanity). */
  annualisedCompoundPercent: number;
  verdict: string;
  redFlags: string[];
  assessment: RiskAssessment;
}

export function assessInvestmentOffer(input: {
  amountInr: number;
  /** Total amount promised back (principal + profit). */
  promisedTotalInr: number;
  days: number;
  guaranteed?: boolean;
  upfrontFeeInr?: number;
  viaTelegramOrWhatsappGroup?: boolean;
}): InvestmentOfferResult {
  const { amountInr, promisedTotalInr, days } = input;
  if (!(amountInr > 0) || !(promisedTotalInr > 0) || !(days > 0)) {
    return {
      valid: false, profitInr: 0, returnPercent: 0,
      annualisedSimplePercent: 0, annualisedCompoundPercent: 0,
      verdict: "Sahi rakam aur din bharo — amount, wapas milne wali rakam aur kitne din me, teeno chahiye.",
      redFlags: [], assessment: evaluateRisk([]),
    };
  }
  const profitInr = promisedTotalInr - amountInr;
  const returnPercent = (profitInr / amountInr) * 100;
  const annualisedSimplePercent = returnPercent * (365 / days);
  const annualisedCompoundPercent = Math.min(
    (Math.pow(promisedTotalInr / amountInr, 365 / days) - 1) * 100, 1e9);

  const signals: Signal[] = [];
  const redFlags: string[] = [];
  const a = annualisedSimplePercent;
  if (a > 60) {
    signals.push(sig("absurd_annualised_return", 92, 0.92,
      `Waada kiya gaya return saal ke hisaab se lagbhag ${Math.round(a)}% hai. Bank FD ~7% aur share bazaar lambe samay me ~12% ke aas-paas deta hai, woh bhi guarantee ke bina. Itna return koi asli scheme nahi de sakti — ye scam ka sabse bada saboot hai.`));
    redFlags.push(`Saalana ~${Math.round(a)}% return ka waada — namumkin hai.`);
  } else if (a > 25) {
    signals.push(sig("very_high_annualised_return", 80, 0.85,
      `Waada kiya gaya return saal ke hisaab se lagbhag ${Math.round(a)}% hai — FD (~7%) aur share bazaar (~12%, bina guarantee) se kahin zyada. Aisa waada scam me hi milta hai.`));
    redFlags.push(`Saalana ~${Math.round(a)}% return ka waada — bahut zyada hai.`);
  } else if (a > 12) {
    signals.push(sig("high_annualised_return", 55, 0.7,
      `Waada kiya gaya return saal ke hisaab se lagbhag ${Math.round(a)}% hai — FD se zyada aur bina risk ke itna milna mushkil hai. Scheme SEBI/RBI registered hai ya nahi, pehle verify karo.`));
    redFlags.push(`Saalana ~${Math.round(a)}% — FD se zyada, verify karo.`);
  }
  if (input.guaranteed && a > 8) {
    signals.push(sig("guaranteed_return_claim", 75, 0.85,
      "'Guaranteed/pakka return' ka daava hai. SEBI-registered salahkar bhi return ki guarantee nahi de sakta — guarantee shabd hi red flag hai."));
    redFlags.push("Guaranteed return ka daava.");
  }
  if ((input.upfrontFeeInr ?? 0) > 0) {
    signals.push(sig("upfront_fee", 80, 0.85,
      `Pehle ₹${input.upfrontFeeInr} fee/deposit maanga ja raha hai. Asli naukri ya investment me pehle paise nahi diye jate — fee lekar gayab hona hi inka kaam hai.`));
    redFlags.push("Pehle fee/deposit maanga ja raha hai.");
  }
  if (input.viaTelegramOrWhatsappGroup) {
    signals.push(sig("chat_group_investment", 70, 0.8,
      "Telegram/WhatsApp group se investment/job ka offer hai — task-fraud aur nakli trading app wale scam yahi se chalte hain."));
    redFlags.push("Telegram/WhatsApp group se offer.");
  }

  const verdict =
    a > 60 ? "Namumkin return — lagbhag pakka scam. Paise mat lagao."
    : a > 25 ? "Bahut zyada return ka waada — scam ki poori sambhavna hai."
    : a > 12 ? "Return zyada hai — bina verify kiye paise mat lagao."
    : "Return ka number apne aap me namumkin nahi hai, lekin scheme asli hai ya nahi ye is calculator se pata nahi chalta. Registration aur company khud verify karo.";

  return {
    valid: true, profitInr, returnPercent,
    annualisedSimplePercent, annualisedCompoundPercent,
    verdict, redFlags, assessment: evaluateRisk(signals),
  };
}

/* ======================================================================
 * Feature 5 — Courier / customs scam checker (EN + Hindi/Hinglish rules)
 * Extends checkScamText with courier-specific patterns. Rules only.
 * ==================================================================== */

export interface CourierCheckResult {
  assessment: RiskAssessment;
  matchedPatterns: string[];
  advice: string;
}

const COURIER_BRANDS = /(fedex|blue ?dart|delhivery|dtdc|india post|dhl|ups|ecom express|xpressbees|कूरियर|पार्सल)/i;

export function checkCourierScam(text: string): CourierCheckResult {
  const t = text.toLowerCase();
  const signals: Signal[] = [];
  const matched: string[] = [];
  const add = (kind: string, sev: number, conf: number, evidence: string, label: string) => {
    signals.push(sig(kind, sev, conf, evidence));
    matched.push(label);
  };

  const hasBrand = COURIER_BRANDS.test(t);
  if (hasBrand && /(parcel|package|shipment|consignment|पार्सल|पैकेज).{0,60}(held|seized|stuck|roka|rok liya|atka|customs|clearance|illegal|drugs|narcotics|pakda)/.test(t))
    add("courier_parcel_held", 85, 0.85,
      "Parcel rokne/seize karne ki baat hai. Asli courier/customs phone par aise dhamki nahi deta aur fee nahi maangta.",
      "Parcel held/seized claim");
  if (/(customs|कस्टम).{0,50}(duty|fee|charge|clearance|payment|pay|bharo|jama)/.test(t) ||
      /(duty|clearance fee|customs fee).{0,40}(upi|link|pay|bhejo|bharo)/.test(t))
    add("customs_fee_demand", 88, 0.88,
      "Customs duty/fee phone ya link par bharne ko kaha ja raha hai — asli customs duty official portal/challan se hoti hai, UPI link se nahi.",
      "Customs fee demand");
  if (hasBrand && /(press 9|9 dabao|press 1|1 dabao|officer se baat|customs officer|verification ke liye)/.test(t))
    add("courier_ivr_officer", 80, 0.85,
      "Courier ke naam par 'number dabao / officer se baat karo' wala setup hai — nakli call centre ka pattern hai.",
      "IVR/officer routing");
  if (/(aadhaar|aadhar|आधार).{0,50}(parcel|package|पार्सल|linked|juda|use hua|misuse)/.test(t) ||
      /(parcel|पार्सल).{0,50}(aadhaar|aadhar|आधार)/.test(t))
    add("aadhaar_parcel_link", 82, 0.85,
      "Parcel ke saath Aadhaar judne ki baat karke daraya ja raha hai — ye digital-arrest scam ki shuruaat hoti hai. Call kaato.",
      "Aadhaar-linked parcel scare");
  if (/(address|pata|delivery).{0,50}(update|confirm|galat|wrong|fail).{0,60}(link|fee|charge|pay|₹|rs\.?)/.test(t) ||
      /(delivery|redelivery).{0,30}(fee|charge).{0,40}(link|upi|pay)/.test(t))
    add("redelivery_fee_link", 78, 0.82,
      "Address update/redelivery ke naam par link se fee maangi ja rahi hai — asli courier chhoti fee ke liye payment link nahi bhejta, ye card/UPI chori ka jaal hai.",
      "Redelivery/address fee link");
  if (/(drugs|narcotics|illegal items|contraband|नशीला|गैरकानूनी).{0,60}(parcel|package|name par|aapke naam)/.test(t))
    add("illegal_parcel_accusation", 90, 0.9,
      "Aapke naam ke parcel me drugs/illegal cheez ka ilzaam hai — police/customs aise phone par case nahi banati. Ye dara kar paise nikalne ki chaal hai, call kaato aur 1930 par report karo.",
      "Illegal parcel accusation");

  // Merge general scam-text signals, de-duplicated by kind.
  const base = checkScamText(text);
  const seen = new Set(signals.map((s) => s.kind));
  const merged = [...signals, ...base.signals.filter((s) => !seen.has(s.kind))];
  return {
    assessment: evaluateRisk(merged),
    matchedPatterns: matched,
    advice:
      "Parcel ki asli jaankari ke liye courier ki official website/app par khud tracking number dalo — call/message me diye link ya number par bharosa mat karo. Paisa gaya ho to turant 1930 par call karo.",
  };
}

/* ======================================================================
 * Feature 8 — UPI ID verifier
 * Format check + handle lookup + a name-match checklist for the human.
 * This cannot ask the bank who owns the ID (no network, no NPCI lookup),
 * so it never claims an ID is "verified" — it tells you what to check on
 * the payment screen before entering your PIN.
 * ==================================================================== */

/** Well-known UPI handles -> app/bank. Handles get added over time; an
 *  unknown handle is NOT proof of fraud, only "not in this local table". */
export const UPI_HANDLES: Record<string, { app: string; bank?: string }> = {
  okhdfcbank: { app: "Google Pay", bank: "HDFC Bank" },
  okaxis: { app: "Google Pay", bank: "Axis Bank" },
  okicici: { app: "Google Pay", bank: "ICICI Bank" },
  oksbi: { app: "Google Pay", bank: "State Bank of India" },
  okbizaxis: { app: "Google Pay (business)", bank: "Axis Bank" },
  ybl: { app: "PhonePe", bank: "Yes Bank" },
  ibl: { app: "PhonePe", bank: "ICICI Bank" },
  axl: { app: "PhonePe", bank: "Axis Bank" },
  paytm: { app: "Paytm", bank: "Paytm Payments Bank" },
  ptyes: { app: "Paytm", bank: "Yes Bank" },
  ptsbi: { app: "Paytm", bank: "State Bank of India" },
  apl: { app: "Amazon Pay", bank: "Axis Bank" },
  upi: { app: "BHIM / any UPI app" },
  sbi: { app: "SBI / BHIM SBI Pay", bank: "State Bank of India" },
  hdfcbank: { app: "HDFC Bank app", bank: "HDFC Bank" },
  icici: { app: "ICICI Bank app", bank: "ICICI Bank" },
  axisbank: { app: "Axis Bank app", bank: "Axis Bank" },
  kotak: { app: "Kotak Bank app", bank: "Kotak Mahindra Bank" },
  jupiteraxis: { app: "Jupiter", bank: "Axis Bank" },
  fbl: { app: "Fi / Federal Bank apps", bank: "Federal Bank" },
  cbin: { app: "Central Bank apps", bank: "Central Bank of India" },
  pnb: { app: "PNB apps", bank: "Punjab National Bank" },
  barodampay: { app: "Bank of Baroda apps", bank: "Bank of Baroda" },
};

export interface UpiIdResult {
  vpa: string;
  formatValid: boolean;
  localPart?: string;
  handle?: string;
  handleInfo?: { app: string; bank?: string };
  /** Human checklist; ok=null means "you must confirm this yourself". */
  checklist: { label: string; ok: boolean | null }[];
  assessment: RiskAssessment;
  notes: string[];
}

const BRAND_CLAIM = /\b(sbi|hdfc|icici|axis|paytm|phonepe|gpay|googlepay|amazon|bank|govt|sarkar|police|customs|refund|support|helpline|customer ?care)\b/i;

export function verifyUpiId(vpaRaw: string, expectedName?: string): UpiIdResult {
  const vpa = vpaRaw.trim().toLowerCase();
  const signals: Signal[] = [];
  const notes: string[] = [];
  const checklist: { label: string; ok: boolean | null }[] = [];

  const formatValid = /^[a-z0-9][a-z0-9._\-+]{1,63}@[a-z][a-z0-9.\-]{1,63}$/.test(vpa);
  checklist.push({ label: "UPI ID ka format sahi hai (naam@bank jaisa)", ok: formatValid });
  if (!formatValid) {
    signals.push(sig("upi_id_bad_format", 65, 0.8,
      `'${vpaRaw.trim()}' sahi UPI ID jaisi nahi lagti — sahi ID me @ ke pehle naam/number aur baad me bank/app ka handle hota hai.`));
    return { vpa, formatValid, checklist, assessment: evaluateRisk(signals), notes };
  }

  const [localPart, handle] = vpa.split("@");
  const handleInfo = UPI_HANDLES[handle];
  checklist.push({
    label: handleInfo
      ? `Handle @${handle} pehchana gaya: ${handleInfo.app}${handleInfo.bank ? ` / ${handleInfo.bank}` : ""}`
      : `Handle @${handle} is local table me nahi hai (iska matlab nakli nahi hai — naye handle bhi hote hain)`,
    ok: handleInfo ? true : null,
  });
  if (!handleInfo) {
    signals.push(sig("upi_unknown_handle", 30, 0.5,
      `@${handle} handle pehchana nahi gaya. Naya handle ho sakta hai, lekin payment screen par dikhne wala naam khaas dhyaan se check karo.`));
  }

  if (/^[6-9]\d{9}$/.test(localPart)) {
    notes.push("ID me mobile number hai. Number usi insaan ka hai jise paise bhejne hain, ye phone karke confirm karo — ek digit galat hua to paisa kisi aur ko jayega.");
    checklist.push({ label: "Mobile number wali ID hai — number sahi insaan ka hai, confirm kiya", ok: null });
  }

  if (BRAND_CLAIM.test(localPart) && !handleInfo) {
    signals.push(sig("upi_brand_claim_unknown_handle", 72, 0.8,
      "ID me bank/company jaisa naam hai lekin handle pehchana nahi gaya — nakli 'bank/support' ID ho sakti hai. Bank apni UPI ID se refund/support nahi karta."));
  } else if (/\b(refund|support|helpline|customercare|customer\.care)\b/.test(localPart.replace(/[._\-+]/g, ""))) {
    signals.push(sig("upi_support_claim", 72, 0.8,
      "ID me refund/support/helpline jaisa shabd hai — asli company refund ke liye aapko UPI ID par paise bhejne ko nahi kehti."));
  }

  if (expectedName) {
    const nameTokens = expectedName.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 3);
    const localFolded = localPart.replace(/[^a-z0-9]/g, "");
    const echoes = nameTokens.some((w) => localFolded.includes(w));
    checklist.push({
      label: echoes
        ? `ID me '${expectedName}' ke naam ka hissa dikh raha hai`
        : `ID me '${expectedName}' ka naam nahi dikh raha — payment screen par bank wala naam match karo`,
      ok: echoes ? true : null,
    });
    if (!echoes && !/^\d+$/.test(localFolded)) {
      signals.push(sig("upi_name_not_in_id", 45, 0.6,
        `Jise paise bhejne hain (${expectedName}) uska naam ID me nahi dikh raha. PIN dalne se pehle payment screen par dikhne wala registered naam zaroor match karo.`));
    }
  }
  checklist.push({ label: "Payment screen par dikhne wala registered naam sahi insaan/company ka hai", ok: null });
  checklist.push({ label: "Amount khud dala hai, kisi ke bheje link/QR se bhara hua nahi hai", ok: null });
  notes.push("Yaad rakho: paise pane ke liye PIN kabhi nahi lagta. PIN dala matlab paise aapke account se jayenge.");

  return { vpa, formatValid, localPart, handle, handleInfo, checklist, assessment: evaluateRisk(signals), notes };
}

/* ======================================================================
 * Feature 9 — QR unmasker
 * Decodes what a QR payload *would do* before you scan/pay: UPI payment,
 * website, Wi-Fi join, phone call, SMS, email, location, or plain text.
 * Input is the already-decoded string (camera decoding is the UI's job).
 * ==================================================================== */

export type QrPayloadKind = "upi" | "url" | "wifi" | "tel" | "sms" | "mailto" | "geo" | "text" | "empty";

export interface QrUnmaskResult {
  kind: QrPayloadKind;
  /** Plain Hinglish: what happens if you act on this QR. */
  summary: string;
  details: Record<string, string>;
  assessment: RiskAssessment;
}

export function unmaskQrPayload(payloadRaw: string): QrUnmaskResult {
  const payload = payloadRaw.trim();
  if (!payload) {
    return { kind: "empty", summary: "QR khaali hai.", details: {}, assessment: evaluateRisk([]) };
  }

  if (/upi:\/\//i.test(payload)) {
    const upi = parseUpiPayload(payload);
    const who = upi.payeeName ?? upi.payeeVpa ?? "anjaan";
    const summary = upi.amount
      ? `Ye payment QR hai: PIN dalne par ₹${upi.amount} '${who}' (${upi.payeeVpa ?? "ID nahi mili"}) ko jayenge. Paise aayenge nahi, jayenge.`
      : `Ye payment QR hai: amount aap daloge aur PIN dalne par paise '${who}' (${upi.payeeVpa ?? "ID nahi mili"}) ko jayenge.`;
    const details: Record<string, string> = {};
    if (upi.payeeVpa) details.payeeVpa = upi.payeeVpa;
    if (upi.payeeName) details.payeeName = upi.payeeName;
    if (upi.amount !== undefined) details.amountInr = String(upi.amount);
    if (upi.note) details.note = upi.note;
    const handleCheck = upi.payeeVpa ? verifyUpiId(upi.payeeVpa, upi.payeeName) : undefined;
    const extra = handleCheck?.assessment.signals.filter(
      (s) => !upi.assessment.signals.some((u) => u.kind === s.kind)) ?? [];
    return { kind: "upi", summary, details, assessment: evaluateRisk([...upi.assessment.signals, ...extra]) };
  }

  if (/^wifi:/i.test(payload)) {
    // WIFI:T:WPA;S:NetworkName;P:password;H:true;;
    const fields: Record<string, string> = {};
    for (const part of payload.slice(5).split(";")) {
      const idx = part.indexOf(":");
      if (idx > 0) fields[part.slice(0, idx).toUpperCase()] = part.slice(idx + 1);
    }
    const signals: Signal[] = [];
    const ssid = fields.S ?? "(naam nahi mila)";
    const security = (fields.T ?? "").toUpperCase();
    if (!security || security === "NOPASS") {
      signals.push(sig("wifi_open_network", 55, 0.75,
        "Ye bina password wala (open) Wi-Fi hai — aise network par bank/UPI app mat chalao, traffic dekha ja sakta hai."));
    }
    if (/free|railway|airport|bank|sbi|hdfc|jio|airtel/i.test(ssid) && security !== "WPA" && security !== "WPA2" && security !== "WPA3") {
      signals.push(sig("wifi_lookalike_ssid", 60, 0.7,
        `Wi-Fi ka naam '${ssid}' kisi badi jagah/company jaisa hai lekin security kamzor hai — nakli hotspot (evil twin) ho sakta hai.`));
    }
    return {
      kind: "wifi",
      summary: `Ye Wi-Fi QR hai: scan karne par phone '${ssid}' network se jud jayega${fields.P ? " (password QR me hi hai)" : ""}.`,
      details: { ssid, security: security || "open/none", hidden: fields.H ?? "false" },
      assessment: evaluateRisk(signals),
    };
  }

  if (/^tel:/i.test(payload)) {
    const number = payload.slice(4).trim();
    const check = checkScamNumber(number);
    return {
      kind: "tel",
      summary: `Ye call QR hai: scan karne par ${number} par call lagegi. Call karne se pehle number pehchano.`,
      details: { number, normalized: check.normalized, numberKind: check.kind },
      assessment: check.assessment,
    };
  }

  if (/^(sms|smsto):/i.test(payload)) {
    const rest = payload.replace(/^(sms|smsto):/i, "");
    const [number, ...bodyParts] = rest.split(":");
    const body = bodyParts.join(":").replace(/^body=/i, "");
    const signals: Signal[] = [];
    if (body) {
      signals.push(...checkScamText(body).signals);
      if (/(otp|pin|password|code)/i.test(body)) {
        signals.push(sig("sms_prefilled_secret", 70, 0.8,
          "SMS me pehle se OTP/PIN/code jaisi cheez bhari hai — bhejne se pehle padho, aisa SMS aapke account ki chaabi bhej sakta hai."));
      }
    }
    return {
      kind: "sms",
      summary: `Ye SMS QR hai: ${number} ko SMS jayega${body ? `, message pehle se bhara hai: "${body.slice(0, 80)}"` : ""}. Bhejne se pehle message padho.`,
      details: { number, body },
      assessment: evaluateRisk(signals),
    };
  }

  if (/^mailto:/i.test(payload)) {
    const email = payload.slice(7).split("?")[0];
    return {
      kind: "mailto",
      summary: `Ye email QR hai: ${email} ko email likhne ki screen khulegi.`,
      details: { email },
      assessment: evaluateRisk([]),
    };
  }

  if (/^geo:/i.test(payload)) {
    return {
      kind: "geo",
      summary: "Ye location QR hai: map me ek jagah khulegi. Wahan jaane se pehle jagah pehchano.",
      details: { coordinates: payload.slice(4) },
      assessment: evaluateRisk([]),
    };
  }

  if (/^https?:\/\/\S+$/i.test(payload) || /^www\.\S+$/i.test(payload)) {
    const url = payload.startsWith("www.") ? `https://${payload}` : payload;
    let host = url;
    try { host = new URL(url).hostname; } catch { /* keep raw */ }
    return {
      kind: "url",
      summary: `Ye website QR hai: scan karne par '${host}' khulegi. Password/OTP dalne se pehle website ka naam dhyaan se padho.`,
      details: { url, host },
      assessment: checkUrl(url),
    };
  }

  return {
    kind: "text",
    summary: "Ye aam text QR hai — koi payment/call nahi hoga, sirf text dikhega. Text me link/number ho to alag se check karo.",
    details: { text: payload.slice(0, 200) },
    assessment: checkScamText(payload),
  };
}

/* ======================================================================
 * Feature 10 — Daily scam alert (30 rotating Hinglish alerts)
 * Deterministic by calendar date: same alert all day, rotates daily.
 * Educational tips only — not live threat intelligence.
 * ==================================================================== */

export interface DailyScamAlert { id: number; title: string; tip: string }

export const DAILY_SCAM_ALERTS: DailyScamAlert[] = [
  { id: 1, title: "OTP kabhi mat batao", tip: "Bank, police, courier — koi bhi asli company phone par OTP nahi maangti. OTP maanga matlab scam." },
  { id: 2, title: "Paise pane ke liye PIN nahi lagta", tip: "UPI par refund/inaam pane ke liye PIN ya approve kabhi nahi hota. PIN dala to paise jayenge." },
  { id: 3, title: "Digital arrest jhooth hai", tip: "Police/CBI video call par giraftar nahi karti. Aisi call aaye to kaato aur 1930 par report karo." },
  { id: 4, title: "TRAI SIM band nahi karta", tip: "TRAI aam logo ko SIM band karne ki call nahi karta. Dhamki wali call kaato, Chakshu par report karo." },
  { id: 5, title: "Parcel/customs fee scam", tip: "Customs phone par UPI se fee nahi maangta. Parcel ki jaankari official website par khud tracking dal kar dekho." },
  { id: 6, title: "Job ke liye fee nahi", tip: "Asli naukri joining fee ya security deposit nahi maangti. Pehle paise maange to scam hai." },
  { id: 7, title: "Guaranteed return jhooth hai", tip: "Share/trading me return ki guarantee koi nahi de sakta. Paisa double ka waada matlab scam." },
  { id: 8, title: "AnyDesk/TeamViewer mat lagao", tip: "Kisi ke kehne par remote-access app lagaya to phone ka poora control uske paas chala jayega." },
  { id: 9, title: "QR scan = paise jana", tip: "QR scan karke PIN dalne se paise jate hain, aate nahi. 'Refund QR' naam ki koi cheez nahi hoti." },
  { id: 10, title: "Customer care number Google se mat lo", tip: "Search me dikhne wale nakli helpline number aam hain. Number hamesha card ya official app se lo." },
  { id: 11, title: "Bijli bill wali dhamki", tip: "'Aaj raat bijli kat jayegi, is link se bill bharo' — ye scam hai. Bill official app/website se bharo." },
  { id: 12, title: "KYC update ka link", tip: "Bank SMS/WhatsApp par KYC link nahi bhejta. KYC bank branch ya official app se hota hai." },
  { id: 13, title: "Lottery/inaam ki fee", tip: "Inaam jeetne par pehle fee maangi jaye to woh inaam nahi, jaal hai." },
  { id: 14, title: "Call forwarding wala code", tip: "*21* jaisa code dalne ko kaha jaye to mana karo — tumhari calls aur OTP thag ke paas jayenge." },
  { id: 15, title: "Screenshot saboot nahi hai", tip: "'Payment ho gaya' ka screenshot nakli ho sakta hai. Paise aaye ya nahi, apne bank balance se check karo." },
  { id: 16, title: "Awaaz ki nakal (voice clone)", tip: "Rishtedaar ki awaaz me paise maange jayein to pehle unke asli number par call karke confirm karo. Family code word rakho." },
  { id: 17, title: "Nakli bank app", tip: "Bank app sirf Play Store/App Store se lo, developer ka naam check karo. WhatsApp par aaya APK kabhi mat lagao." },
  { id: 18, title: "Short link se savdhaan", tip: "bit.ly jaisa chhota link asli website chhupata hai. Kholne se pehle SurakshaAI me check karo." },
  { id: 19, title: "Screen share par bank app nahi", tip: "Video call/screen share chalu ho to bank app ya UPI kabhi mat kholo." },
  { id: 20, title: "Paisa gaya to 1930 turant", tip: "Scam me paisa gaya ho to pehle ghante me 1930 par call karo — paisa rukne ka chance sabse zyada tabhi hota hai." },
  { id: 21, title: "Aadhaar OTP kisi ko nahi", tip: "Aadhaar OTP se SIM, loan, account khul sakta hai. OTP sirf khud ke kaam ke liye dalo." },
  { id: 22, title: "Task wala kaam = jaal", tip: "'Video like karo, roz ₹3000 kamao' pehle chhota paisa dekar phir deposit maangta hai. Ye task fraud hai." },
  { id: 23, title: "Safe account nahi hota", tip: "'Paise safe/verification account me bhejo' — aisa koi account nahi hota, paisa seedha thag ko jata hai." },
  { id: 24, title: "UPI ID ka naam match karo", tip: "PIN dalne se pehle payment screen par dikhne wala naam padho — wahi asli pane wala hai." },
  { id: 25, title: "Free Wi-Fi par bank nahi", tip: "Railway/cafe ke free ya nakli Wi-Fi par bank/UPI app mat chalao." },
  { id: 26, title: "Password har jagah alag", tip: "Ek password leak hua to saare account khul jate hain. Bank/email ka password sabse alag aur lamba rakho." },
  { id: 27, title: "2-step verification on karo", tip: "WhatsApp, Gmail, bank app — sab me 2-step verification/PIN on rakho." },
  { id: 28, title: "Anjaan number ki video call", tip: "Anjaan video call par chehra dikhana recording/blackmail ka jaal ho sakta hai. Call kaato." },
  { id: 29, title: "Investment app ki jaanch", tip: "Trading app SEBI-registered hai ya nahi, pehle check karo. Play Store par hona hi kaafi nahi hai." },
  { id: 30, title: "Jaldi ka pressure = red flag", tip: "'Abhi karo, warna account band' — jo sochne ka time na de, woh lagbhag hamesha thag hota hai. Ruko, ghar walo se poochho." },
];

/** Deterministic pick: same alert for everyone on the same calendar date. */
export function getDailyScamAlert(date: Date = new Date()): DailyScamAlert {
  const start = new Date(date.getFullYear(), 0, 0);
  const dayOfYear = Math.floor((date.getTime() - start.getTime()) / 86_400_000);
  return DAILY_SCAM_ALERTS[((dayOfYear % 30) + 30) % 30];
}

/* ======================================================================
 * Features 3, 6, 7 — Structured guides (data only)
 * Steps/checklists with official links only. Link targets are the
 * official portals named in the brief; verify they still resolve when
 * the UI ships, as government portals do move.
 * ==================================================================== */

export interface ScamGuideData {
  feature: 3 | 6 | 7;
  id: string;
  title: string;
  summary: string;
  steps: string[];
  checklist: string[];
  officialLinks: { label: string; url: string }[];
}

export const SCAM_GUIDES_V4: ScamGuideData[] = [
  {
    feature: 3,
    id: "report-scam-1930",
    title: "Scam report karo — 1930 aur cybercrime.gov.in",
    summary: "Paisa gaya ho ya sirf koshish hui ho, report karne se paisa rukne aur dusro ke bachne ka chance badhta hai.",
    steps: [
      "Paisa gaya hai to sabse pehle 1930 par call karo — pehle ghante me report karne par paisa freeze hone ka chance sabse zyada hota hai.",
      "Apne bank ko bhi turant call karke transaction dispute/freeze ki request karo (number card ke peeche ya official app se lo).",
      "cybercrime.gov.in par jaakar 'Report Cyber Crime' me shikayat darj karo — transaction id, number, screenshot sambhal kar rakho.",
      "Scam wala number Chakshu (Sanchar Saathi) par bhi report karo taaki number band ho sake.",
      "Shikayat ka acknowledgement number note karke rakho aur bank ko bhi batao.",
    ],
    checklist: [
      "1930 par call kiya",
      "Bank ko freeze/dispute bola",
      "cybercrime.gov.in par shikayat darj ki",
      "Screenshot/transaction id sambhal kar rakhe",
      "Scam number Chakshu par report kiya",
    ],
    officialLinks: [
      { label: "National Cyber Crime Reporting Portal", url: "https://cybercrime.gov.in" },
      { label: "Helpline: 1930 (call)", url: "tel:1930" },
      { label: "Sanchar Saathi — Chakshu (scam number report)", url: "https://sancharsaathi.gov.in" },
    ],
  },
  {
    feature: 6,
    id: "aadhaar-lock",
    title: "Aadhaar lock / biometric lock — UIDAI",
    summary: "Aadhaar lock karne se koi tumhare Aadhaar se biometric authentication nahi kar sakta, jab tak tum khud unlock na karo.",
    steps: [
      "uidai.gov.in ya mAadhaar app kholo aur apne registered mobile par aaye OTP se login karo.",
      "'Aadhaar Lock/Unlock' ya 'Biometric Lock' wala option chuno.",
      "Lock on karo — ab Aadhaar number se biometric authentication band rahega.",
      "Jab khud ko Aadhaar authentication chahiye ho, wahi se kuch der ke liye unlock karo aur kaam ke baad phir lock kar do.",
      "Virtual ID (VID) bhi bana sakte ho taaki asli Aadhaar number har jagah na dena pade.",
    ],
    checklist: [
      "Registered mobile number Aadhaar se juda hai",
      "mAadhaar/UIDAI par biometric lock on kiya",
      "Unlock karne ka tareeka samajh liya",
      "Aadhaar ki photocopy par 'kis kaam ke liye' likh kar dena yaad rakha",
    ],
    officialLinks: [
      { label: "UIDAI official website", url: "https://uidai.gov.in" },
    ],
  },
  {
    feature: 7,
    id: "sanchar-saathi-sim",
    title: "Sanchar Saathi — apne naam ke SIM aur scam number report",
    summary: "Tumhare naam par kitne mobile connection hain ye dekho, anjaan connection band karao, aur scam call/SMS report karo.",
    steps: [
      "sancharsaathi.gov.in kholo.",
      "'Know Mobile Connections in Your Name' (TAFCOP) me apna number dal kar OTP se dekho ki tumhare naam par kitne connection hain.",
      "Jo connection tumhara nahi hai, use wahi se report/block karne ki request karo.",
      "Scam/fraud call ya SMS aaya ho to 'Chakshu' me woh number report karo.",
      "Phone kho gaya ho to 'CEIR' se IMEI block karne ki request karo taaki phone kisi kaam ka na rahe.",
    ],
    checklist: [
      "Apne naam ke saare connection check kiye",
      "Anjaan connection report kiya",
      "Scam number Chakshu par report kiya",
      "Khoya phone ho to CEIR par IMEI block kiya",
    ],
    officialLinks: [
      { label: "Sanchar Saathi official portal", url: "https://sancharsaathi.gov.in" },
    ],
  },
];

/* ======================================================================
 * Feature 31 — Voice-clone code-word verification flow
 * HONEST LIMIT: this does NOT listen to or analyse anyone's voice and
 * cannot detect a voice clone. It is a guided quiz: when a caller claims
 * to be family and asks for money, you ask the questions and mark whether
 * the answers were right. The code word itself is never stored here —
 * only whether the family has set one.
 * ==================================================================== */

export interface CodeWordQuestion {
  id: string;
  prompt: string;
  /** Failing this question fails the whole quiz immediately. */
  critical: boolean;
}

export const CODE_WORD_QUESTIONS: CodeWordQuestion[] = [
  { id: "code-word", prompt: "Hamara family code word kya hai?", critical: true },
  { id: "shared-memory", prompt: "Pichhli baar hum sab saath kahan gaye the / kya khaya tha? (koi aisi baat jo sirf ghar wale jaante hain)", critical: false },
  { id: "callback", prompt: "Main tumhe tumhare saved number par wapas call karta/karti hoon — wahi number uthana.", critical: false },
];

export type QuizPhase = "not-set" | "ready" | "asking" | "passed" | "failed";

export interface CodeWordQuizState {
  phase: QuizPhase;
  index: number;
  correctCount: number;
  wrongCount: number;
  message: string;
}

export function createCodeWordQuiz(codeWordSet: boolean): CodeWordQuizState {
  if (!codeWordSet) {
    return {
      phase: "not-set", index: 0, correctCount: 0, wrongCount: 0,
      message: "Pehle ghar walo ke saath ek code word tay karo (koi aisa shabd jo social media par na ho). Bina code word ke awaaz ki nakal pehchanna mushkil hai.",
    };
  }
  return {
    phase: "ready", index: 0, correctCount: 0, wrongCount: 0,
    message: "Caller se ye sawaal poochho. Paise bhejne se pehle saare jawab sahi hone chahiye.",
  };
}

export type QuizAction = { type: "start" } | { type: "answer"; correct: boolean } | { type: "reset"; codeWordSet: boolean };

/** Pure state machine. Pass = every question answered correctly.
 *  Fail = critical (code-word) question wrong, or 2 wrong answers. */
export function codeWordQuizReducer(state: CodeWordQuizState, action: QuizAction): CodeWordQuizState {
  if (action.type === "reset") return createCodeWordQuiz(action.codeWordSet);
  if (action.type === "start") {
    if (state.phase !== "ready") return state;
    return { ...state, phase: "asking", index: 0, correctCount: 0, wrongCount: 0,
      message: CODE_WORD_QUESTIONS[0].prompt };
  }
  // answer
  if (state.phase !== "asking") return state;
  const question = CODE_WORD_QUESTIONS[state.index];
  const correctCount = state.correctCount + (action.correct ? 1 : 0);
  const wrongCount = state.wrongCount + (action.correct ? 0 : 1);

  if (!action.correct && question.critical) {
    return { phase: "failed", index: state.index, correctCount, wrongCount,
      message: "Code word galat hai — ye tumhara rishtedaar nahi lagta. Paise bilkul mat bhejo, call kaato aur asli number par khud call karo." };
  }
  if (wrongCount >= 2) {
    return { phase: "failed", index: state.index, correctCount, wrongCount,
      message: "Do jawab galat hue — caller par bharosa mat karo. Paise mat bhejo, asli number par khud call karke confirm karo." };
  }
  const nextIndex = state.index + 1;
  if (nextIndex >= CODE_WORD_QUESTIONS.length) {
    if (wrongCount === 0) {
      return { phase: "passed", index: state.index, correctCount, wrongCount,
        message: "Saare jawab sahi hain. Phir bhi badi rakam ho to saved number par callback karke hi paise bhejo." };
    }
    return { phase: "failed", index: state.index, correctCount, wrongCount,
      message: "Ek jawab galat hua — pakka confirm kiye bina paise mat bhejo. Saved number par callback karo." };
  }
  return { phase: "asking", index: nextIndex, correctCount, wrongCount,
    message: CODE_WORD_QUESTIONS[nextIndex].prompt };
}

/* ======================================================================
 * Feature 32 — Hinglish chat assistant (offline rules, NOT an LLM)
 * Keyword/intent matching over scam topics. It cannot hold a general
 * conversation and says so on fallback. Each answer points to the
 * relevant checker so the user can verify, not just trust the text.
 * ==================================================================== */

export interface AssistantAnswer {
  intent: string;
  answer: string;
  /** Feature/checker the UI should offer next, if any. */
  suggestedChecker: string | null;
  disclaimer: string;
}

export const ASSISTANT_DISCLAIMER =
  "Main offline rules par chalne wala assistant hoon, AI/LLM nahi. Jawab aam jaankari hai — paisa/OTP wala faisla hamesha verify karke lo.";

interface IntentRule {
  intent: string;
  pattern: RegExp;
  answer: string;
  suggestedChecker: string | null;
}

// Order matters: money-already-gone and digital-arrest first.
const ASSISTANT_INTENTS: IntentRule[] = [
  { intent: "money-gone",
    pattern: /(paisa|paise|rakam).{0,30}(gaya|gaye|kat gaya|chala gaya|bhej diya|transfer ho gaya)|scam ho gaya|thag liya|fraud ho gaya/,
    answer: "Turant 1930 par call karo — pehle ghante me report karne par paisa freeze hone ka chance sabse zyada hota hai. Saath me apne bank ko call karke transaction dispute bolo, aur cybercrime.gov.in par shikayat darj karo. Screenshot aur transaction id sambhal kar rakho.",
    suggestedChecker: "guide:report-scam-1930" },
  { intent: "digital-arrest",
    pattern: /(digital arrest|video call).{0,40}(police|cbi|arrest|giraftar)|police.{0,30}(video call|arrest|warrant)/,
    answer: "Digital arrest jaisi koi cheez kanoon me nahi hoti. Police/CBI video call par giraftar nahi karti aur 'safe account' me paise nahi maangti. Call turant kaato, ghar walo ko batao, aur number 1930/Chakshu par report karo.",
    suggestedChecker: "number-checker" },
  { intent: "otp",
    pattern: /\botp\b|one time password/,
    answer: "OTP kisi ko mat batao — bank, police, courier, koi bhi asli company phone par OTP nahi maangti. OTP dene se tumhare account se paisa nikal sakta hai. Agar OTP bata diya hai to turant bank ko call karke account freeze karao aur 1930 par report karo.",
    suggestedChecker: "message-checker" },
  { intent: "upi-collect",
    pattern: /(upi|qr).{0,40}(refund|collect|approve|pin|paise pane|paisa pane)|refund.{0,30}(upi|qr|pin)/,
    answer: "UPI par paise pane ke liye PIN ya approve kabhi nahi lagta. PIN dala matlab paise tumhare account se jayenge. Refund ke naam par aaya QR/link scam hai — use scan mat karo, QR unmasker me daal kar pehle dekho paise kise jayenge.",
    suggestedChecker: "qr-unmasker" },
  { intent: "upi-id",
    pattern: /upi id|upi address|@ok|@ybl|@paytm|vpa/,
    answer: "UPI ID bhejne se pehle UPI ID verifier me check karo: format sahi hai ya nahi, handle (@okhdfcbank, @ybl jaisa) kis app/bank ka hai. Sabse zaroori: PIN dalne se pehle payment screen par dikhne wala registered naam match karo.",
    suggestedChecker: "upi-id-verifier" },
  { intent: "courier",
    pattern: /(parcel|courier|customs|fedex|blue ?dart|delivery).{0,50}(fee|held|roka|seized|charge|duty|aadhaar)|customs/,
    answer: "Courier/customs ke naam par parcel rokne aur fee maangne wala scam bahut chalta hai. Asli customs phone par UPI se fee nahi maangta. Parcel ki jaankari courier ki official website par khud tracking number dal kar dekho, call/message ke link par nahi.",
    suggestedChecker: "courier-checker" },
  { intent: "job-investment",
    pattern: /(job|naukri|work from home|task|investment|trading|share market|paisa double|guaranteed return|earn|kamai)/,
    answer: "Asli naukri joining fee/deposit nahi maangti, aur investment me guaranteed return koi nahi de sakta. Offer ki rakam aur waada kiya return calculator me dalo — saalana return 25% se zyada nikla to lagbhag pakka scam hai.",
    suggestedChecker: "investment-calculator" },
  { intent: "link",
    pattern: /(link|website|url).{0,30}(check|asli|nakli|safe|sahi)|ye link/,
    answer: "Link kholne se pehle link checker me dalo. Bank ke naam jaisi lekin alag spelling wali website, http (bina taale) wala page, ya chhota bit.ly link — ye sab red flag hain. Password/OTP sirf official app/website par dalo jo tum khud type karke kholo.",
    suggestedChecker: "link-checker" },
  { intent: "call-number",
    pattern: /(call aaya|call aayi|number se call|unknown number|anjaan number|trai|sim band)/,
    answer: "TRAI SIM band karne ki call nahi karta aur bank personal mobile/videshi number se OTP nahi maangta. Number ko number checker me dalo, call kaato, aur zaroorat ho to official number par khud call karo. Scam number Chakshu (sancharsaathi.gov.in) par report karo.",
    suggestedChecker: "number-checker" },
  { intent: "fake-app",
    pattern: /(app).{0,30}(asli|nakli|fake|install|apk)|apk/,
    answer: "Bank/UPI app sirf Play Store/App Store se lo aur developer ka naam check karo. WhatsApp/link se aaya APK kabhi install mat karo. App ka naam fake-app checker me dal kar dekho ki woh kisi bank ki nakal to nahi.",
    suggestedChecker: "fake-app-checker" },
  { intent: "report",
    pattern: /(report|shikayat|complaint).{0,30}(kaise|kahan|karu|karun|karna)|1930|cybercrime/,
    answer: "Paisa gaya ho to pehle 1930 par call karo, phir bank ko freeze/dispute bolo. Shikayat cybercrime.gov.in par darj hoti hai aur scam number Chakshu (sancharsaathi.gov.in) par report hota hai. Poori guide report wale section me hai.",
    suggestedChecker: "guide:report-scam-1930" },
  { intent: "aadhaar",
    pattern: /aadhaar|aadhar/,
    answer: "Aadhaar OTP kisi ko mat batao. uidai.gov.in ya mAadhaar app se biometric lock on kar do taaki koi tumhare Aadhaar se authentication na kar sake. Apne naam par kitne SIM hain, ye sancharsaathi.gov.in par check karo.",
    suggestedChecker: "guide:aadhaar-lock" },
  { intent: "password",
    pattern: /password|pin badalna|2.?step|two factor/,
    answer: "Bank aur email ka password lamba (12–16 character), sabse alag rakho aur 2-step verification on karo. Password kisi ko phone/message par mat batao — bank kabhi nahi maangta.",
    suggestedChecker: "password-checker" },
  { intent: "greeting",
    pattern: /^(hi|hello|namaste|namaskar|hey|bhai)\b/,
    answer: "Namaste! Main scam se bachne me madad karta hoon. OTP, UPI, nakli call/link/app, parcel ya job offer — jo bhi shak ho, poochho ya checker me dalo.",
    suggestedChecker: null },
];

export function askAssistant(question: string): AssistantAnswer {
  const q = question.toLowerCase().trim();
  for (const rule of ASSISTANT_INTENTS) {
    if (rule.pattern.test(q)) {
      return { intent: rule.intent, answer: rule.answer, suggestedChecker: rule.suggestedChecker, disclaimer: ASSISTANT_DISCLAIMER };
    }
  }
  return {
    intent: "fallback",
    answer: "Is sawaal ka jawab mere offline rules me nahi hai. Agar koi message/link/number shak wala hai to use checker me dalo. Paisa gaya ho to 1930 par call karo, aur aam shikayat cybercrime.gov.in par hoti hai.",
    suggestedChecker: "message-checker",
    disclaimer: ASSISTANT_DISCLAIMER,
  };
}

/* ======================================================================
 * Feature 33 — Deepfake video check (metadata heuristics + checklist)
 * HONEST LIMIT: without a real detection model this CANNOT tell whether
 * a video is a deepfake. It only flags metadata oddities (forwarded-file
 * names, implausible bitrate, missing fields) and gives a human
 * verification checklist. Confidence is deliberately low.
 * ==================================================================== */

export interface DeepfakeCheckResult {
  assessment: RiskAssessment;
  /** 0..1 — how much weight these heuristics deserve. Always low. */
  confidence: number;
  flags: string[];
  checklist: string[];
  limits: string;
}

export function assessDeepfakeVideo(meta: {
  fileName: string;
  sizeBytes: number;
  mimeType?: string;
  lastModifiedMs?: number;
  durationSec?: number;
  width?: number;
  height?: number;
  hasAudio?: boolean;
  /** Where it came from, if known. */
  source?: "whatsapp-forward" | "social-media" | "direct-recording" | "unknown";
}): DeepfakeCheckResult {
  const signals: Signal[] = [];
  const flags: string[] = [];
  const add = (kind: string, sev: number, evidence: string, flag: string) => {
    signals.push(sig(kind, sev, 0.5, evidence));
    flags.push(flag);
  };

  if (/^(vid|video)[-_ ]?\d{8}/i.test(meta.fileName) || /whatsapp/i.test(meta.fileName) || meta.source === "whatsapp-forward") {
    add("forwarded_video_name", 40,
      "File ka naam forwarded WhatsApp video jaisa hai — asli source aur date chhupa hua hai, isliye bharosa kam rakho.",
      "Forwarded-file name / WhatsApp source");
  }
  if (meta.durationSec && meta.durationSec > 0 && meta.sizeBytes > 0) {
    const kbps = (meta.sizeBytes * 8) / meta.durationSec / 1000;
    if (kbps < 150) {
      add("implausibly_low_bitrate", 45,
        `Video ki quality bahut kam hai (lagbhag ${Math.round(kbps)} kbps) — itni dhundhli video me chehre/awaaz ki nakal chhupana aasan hota hai.`,
        `Very low bitrate (~${Math.round(kbps)} kbps)`);
    }
  }
  if (meta.hasAudio === false) {
    add("no_audio_track", 35,
      "Video me awaaz hi nahi hai — bolne wale ke daave ko awaaz se verify nahi kar sakte.",
      "No audio track");
  }
  if (meta.width && meta.height && (meta.width % 2 !== 0 || meta.height % 2 !== 0)) {
    add("odd_dimensions", 30,
      "Video ke dimensions ajeeb hain (odd number) — aam camera recording me aisa kam hota hai, edit/crop ka sanket ho sakta hai.",
      "Odd video dimensions");
  }
  if (meta.mimeType && !meta.mimeType.startsWith("video/")) {
    add("not_a_video_file", 50,
      `File ka type '${meta.mimeType}' hai, video nahi — naam video jaisa rakh kar kuch aur bheja gaya ho sakta hai.`,
      "File type is not video");
  }
  if (meta.lastModifiedMs && Date.now() - meta.lastModifiedMs < 60 * 60 * 1000 && meta.source === "social-media") {
    add("fresh_social_clip", 30,
      "Video abhi-abhi ka hai aur social media se aaya hai — purani asli khabar se milan karne ka samay nahi mila, jaldi share mat karo.",
      "Very recent social-media clip");
  }

  return {
    assessment: evaluateRisk(signals),
    confidence: 0.3,
    flags,
    checklist: [
      "Video me dikhne wale insaan/ sanstha ke official account par wahi video hai ya nahi, khud jaakar dekho.",
      "Paise/OTP/investment ki baat ho to video par bilkul bharosa mat karo — official number par call karke confirm karo.",
      "Aankhon ka jhapakna, honth aur awaaz ka mel, kaan/gale ke aas-paas dhundhlapan — ye nakal ke sanket ho sakte hain, lekin inka na hona asli hone ka saboot nahi hai.",
      "Reverse image search se dekho ki ye frame pehle kahin aur istemal hua hai ya nahi.",
      "Share karne se pehle kisi bharosemand news source par wahi khabar dhundho.",
    ],
    limits:
      "Ye check sirf file ki jaankari (metadata) dekhta hai, chehra ya awaaz nahi. Ye deepfake hai ya nahi, ye isse pakka nahi kaha ja sakta — shak ho to official source se verify karo.",
  };
}

/* ======================================================================
 * Feature 34 — Screenshot OCR checker
 * Takes text already extracted from a screenshot (pasted by the user, or
 * produced by optional on-device OCR) and runs the scam-text Brain plus
 * fake-payment-screenshot patterns. OCR itself is NOT bundled: the config
 * below describes the optional lazy-CDN path for the UI. Nothing here
 * downloads or executes remote code.
 * ==================================================================== */

export const OCR_TESSERACT_CONFIG = {
  /** Tesseract.js — loaded lazily ONLY when the user taps "screenshot se
   *  text nikalo", never on page load. */
  cdnUrl: "https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js",
  languages: ["eng", "hin"] as const,
  lazyLoad: true,
  /** First use needs internet to fetch the OCR engine + language data
   *  (several MB). After that the browser may cache it. The screenshot
   *  image itself is processed on-device and is not uploaded by us. */
  onlineFirstUseNote:
    "Pehli baar screenshot OCR ke liye internet lagega (OCR engine download hoga). Screenshot aapke phone se bahar nahi bheja jata. Bina internet ke aap text khud paste kar sakte hain.",
  fallback: "paste-text",
} as const;

export interface OcrCheckResult {
  assessment: RiskAssessment;
  source: "ocr" | "pasted";
  notes: string[];
}

export function checkScreenshotText(text: string, source: "ocr" | "pasted" = "pasted"): OcrCheckResult {
  const t = text.toLowerCase();
  const signals: Signal[] = [];
  const notes: string[] = [];

  if (/(payment successful|paid successfully|transaction successful|payment done|भुगतान सफल)/.test(t)) {
    signals.push(sig("payment_success_screenshot", 55, 0.7,
      "'Payment successful' wala screenshot nakli banana bahut aasan hai — ye paise aane ka saboot nahi hai. Apne bank app/balance me khud check karo, screenshot dekh kar samaan/paise mat do."));
    notes.push("Screenshot saboot nahi hota — balance khud check karo.");
  }
  if (/(utr|rrn|transaction id|ref no)/.test(t) && /(successful|success|paid)/.test(t)) {
    notes.push("UTR/transaction id dikh raha hai — use apne bank statement se milao, screenshot ke number par bharosa mat karo.");
  }
  if (source === "ocr") {
    notes.push("OCR se nikla text galat bhi padha ja sakta hai — rakam, number aur naam asli screenshot se mila kar dekho.");
  }

  const base = checkScamText(text);
  const seen = new Set(signals.map((s) => s.kind));
  return {
    assessment: evaluateRisk([...signals, ...base.signals.filter((s) => !seen.has(s.kind))]),
    source,
    notes,
  };
}

/* ======================================================================
 * Feature 35 — Hindi voice result + senior mode
 * speechSynthesis wrapper: speaks the verdict in Hindi (hi-IN) when the
 * platform supports it, and reports honestly when it cannot. Senior mode
 * is a settings type the UI applies (bigger text, voice on, fewer steps).
 * ==================================================================== */

export interface SeniorModeSettings {
  enabled: boolean;
  /** Base font scale, 1 = normal. Senior default 1.3. */
  fontScale: number;
  voiceResults: boolean;
  highContrast: boolean;
  /** One big button per screen, minimal choices. */
  simpleLayout: boolean;
}

export const DEFAULT_SENIOR_MODE: SeniorModeSettings = {
  enabled: false, fontScale: 1, voiceResults: false, highContrast: false, simpleLayout: false,
};

export function seniorModePreset(): SeniorModeSettings {
  return { enabled: true, fontScale: 1.3, voiceResults: true, highContrast: true, simpleLayout: true };
}

/** Merge + clamp untrusted settings (e.g. from storage). */
export function normaliseSeniorMode(partial: Partial<SeniorModeSettings>): SeniorModeSettings {
  const merged = { ...DEFAULT_SENIOR_MODE, ...partial };
  merged.fontScale = Math.min(1.6, Math.max(0.9, Number(merged.fontScale) || 1));
  return merged;
}

export interface SpeakResult { spoken: boolean; reason?: string; lang: string }

/** Speak text in Hindi if speechSynthesis exists. Guarded: in Node/tests
 *  or unsupported browsers it returns spoken:false instead of throwing.
 *  A hi-IN voice may not be installed on every device — then the default
 *  voice reads the text, which we report in `reason`. */
export function speakHindi(text: string, opts: { rate?: number } = {}): SpeakResult {
  const g = globalThis as unknown as {
    speechSynthesis?: {
      getVoices(): { lang: string }[];
      speak(u: unknown): void;
      cancel(): void;
    };
    SpeechSynthesisUtterance?: new (t: string) => { lang: string; rate: number; voice?: unknown };
  };
  if (!g.speechSynthesis || !g.SpeechSynthesisUtterance) {
    return { spoken: false, lang: "hi-IN", reason: "Is device/browser me awaaz (speech) uplabdh nahi hai." };
  }
  const utterance = new g.SpeechSynthesisUtterance(text);
  utterance.lang = "hi-IN";
  utterance.rate = Math.min(1.2, Math.max(0.7, opts.rate ?? 0.95));
  const hindiVoice = g.speechSynthesis.getVoices().find((v) => v.lang.toLowerCase().startsWith("hi"));
  let reason: string | undefined;
  if (hindiVoice) utterance.voice = hindiVoice;
  else reason = "Hindi awaaz is device me nahi mili — default awaaz me padha jayega.";
  g.speechSynthesis.cancel();
  g.speechSynthesis.speak(utterance);
  return { spoken: true, lang: "hi-IN", reason };
}

/** One-line Hindi verdict suitable for speaking aloud. */
export function spokenVerdict(assessment: RiskAssessment): string {
  const head =
    assessment.verdict === "Dangerous" ? "Khatra hai. Ye scam lagta hai."
    : assessment.verdict === "Suspicious" ? "Savdhaan. Ye shak wala lagta hai."
    : "Koi khaas khatra nahi mila, lekin phir bhi savdhaan raho.";
  return `${head} ${assessment.reasons[0] ?? ""}`.trim();
}

/* ======================================================================
 * Feature 36 — Scam practice simulator (20 scenarios)
 * Practice only: recognising patterns in a quiz does not make anyone
 * scam-proof, and the explanations say what to do in real life.
 * ==================================================================== */

export interface SimulatorScenario {
  id: number;
  channel: "call" | "sms" | "whatsapp" | "upi" | "social";
  message: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export const SCAM_SIMULATOR_SCENARIOS: SimulatorScenario[] = [
  { id: 1, channel: "call", message: "\"Main bank se bol raha hoon. Aapka account band hone wala hai, turant OTP bataiye.\"", options: ["OTP bata do", "Call kaato, bank ke official number par khud call karo", "Account number bata do"], correctIndex: 1, explanation: "Bank phone par OTP kabhi nahi maangta. Call kaat kar card ke peeche wale number par khud call karo." },
  { id: 2, channel: "whatsapp", message: "\"Aapne ₹25,000 ka inaam jeeta hai! Claim karne ke liye is QR ko scan karke PIN dalo.\"", options: ["QR scan karke PIN dalo", "Pehle ₹100 bhej kar test karo", "Ignore/block karo — paise pane ke liye PIN nahi lagta"], correctIndex: 2, explanation: "PIN dalne se paise jayenge, aayenge nahi. Inaam wala QR classic scam hai." },
  { id: 3, channel: "call", message: "\"Main CBI officer hoon. Aapke naam par drugs ka parcel pakda gaya hai. Video call par raho, kisi ko mat batao.\"", options: ["Video call par bane raho", "Call kaato, ghar walo ko batao, 1930 par report karo", "Paise bhej kar case band karao"], correctIndex: 1, explanation: "Digital arrest jhooth hai. Police video call par giraftar nahi karti aur chhupane ko nahi kehti." },
  { id: 4, channel: "sms", message: "\"Aapka SIM 2 ghante me band ho jayega. TRAI officer se baat karne ke liye 9 dabayein.\"", options: ["9 dabao", "Call kaato — TRAI aisi call nahi karta", "Apna Aadhaar number batao"], correctIndex: 1, explanation: "TRAI aam logo ko SIM band karne ki call nahi karta. Number Chakshu par report karo." },
  { id: 5, channel: "whatsapp", message: "\"Ghar baithe video like karo, roz ₹3,000 kamao. Shuruaat ke liye ₹500 deposit karo.\"", options: ["₹500 deposit karo", "Pehle kaam karke dekho, deposit baad me", "Mana karo — task fraud hai"], correctIndex: 2, explanation: "Task fraud pehle chhota paisa dekar bharosa banata hai, phir bada deposit lekar gayab ho jata hai." },
  { id: 6, channel: "social", message: "\"Hamare trading group me paisa double guaranteed hai. App download karke ₹10,000 lagao.\"", options: ["App download karke lagao", "Guaranteed return jhooth hai — mana karo", "Dost ko bhi jodo"], correctIndex: 1, explanation: "Return ki guarantee koi nahi de sakta. Nakli trading app me dikhne wala profit bhi nakli hota hai." },
  { id: 7, channel: "sms", message: "\"Bijli ka bill baki hai. Aaj raat connection kat jayega. Is link se turant bill bharo: bit.ly/bill-pay\"", options: ["Link se bill bharo", "Official app/website se bill check karke bharo", "Link par card details dalo"], correctIndex: 1, explanation: "Dhamki + chhota link = scam. Bill hamesha official app se bharo." },
  { id: 8, channel: "call", message: "\"Refund ke liye AnyDesk install karo, main screen par dekh kar madad karunga.\"", options: ["AnyDesk install karo", "Mana karo aur call kaato", "Screen share karke bank app kholo"], correctIndex: 1, explanation: "Remote-access app se thag ko phone ka control mil jata hai. Refund ke liye ye kabhi nahi chahiye." },
  { id: 9, channel: "whatsapp", message: "Rishtedaar ki awaaz me voice note: \"Mera accident ho gaya hai, turant ₹20,000 is number par bhej do, kisi ko mat batana.\"", options: ["Turant paise bhejo", "Unke saved number par call karke aur code word poochh kar confirm karo", "Aadhe paise bhejo"], correctIndex: 1, explanation: "Awaaz ki nakal (voice clone) ho sakti hai. Saved number par callback aur family code word hi sahi pehchan hai." },
  { id: 10, channel: "upi", message: "OLX par khariddaar: \"Main advance bhej raha hoon, ye collect request approve karo aur PIN dalo, paise aa jayenge.\"", options: ["Approve karke PIN dalo", "Mana karo — paise pane ke liye PIN nahi lagta", "Pehle samaan bhej do"], correctIndex: 1, explanation: "Collect request approve karne se paise tumhare account se jayenge. Asli khariddaar seedha paise bhejta hai." },
  { id: 11, channel: "sms", message: "\"Aapka parcel customs me atka hai. ₹499 duty is link se bharo warna parcel wapas jayega.\"", options: ["Link se ₹499 bharo", "Courier ki official site par tracking khud check karo", "Link par UPI PIN dalo"], correctIndex: 1, explanation: "Customs UPI link se duty nahi maangta. Tracking hamesha official website par khud dalo." },
  { id: 12, channel: "call", message: "\"Main police se hoon. Aapke bete ko pakda hai, chhodne ke liye paise bhejo.\"", options: ["Paise bhej do", "Call kaato, bete ko uske number par call karo, phir 112/1930 par report karo", "Ghar ka pata batao"], correctIndex: 1, explanation: "Pehle apne parivar se seedha confirm karo. Police phone par chhodne ke paise nahi maangti." },
  { id: 13, channel: "whatsapp", message: "\"Bank ka naya app aa gaya hai, is APK ko install karke KYC update karo.\"", options: ["APK install karo", "App sirf Play Store se lo, APK kabhi nahi", "KYC ke liye Aadhaar photo bhejo"], correctIndex: 1, explanation: "WhatsApp par aaya bank APK nakli hota hai aur OTP/password chura sakta hai." },
  { id: 14, channel: "social", message: "Mashhoor hasti ka video: \"Meri scheme me ₹5,000 lagao, ek hafte me ₹50,000 pakka.\"", options: ["Paise lagao, video asli lag raha hai", "Deepfake ho sakta hai — official account par verify karo, paise mat lagao", "Dosto ko share karo"], correctIndex: 1, explanation: "Chehre/awaaz ki nakal wala video banana aasan hai. Investment ka waada hi red flag hai." },
  { id: 15, channel: "call", message: "\"Call forwarding chalu karne ke liye *21* wala code dalo, network theek ho jayega.\"", options: ["Code dalo", "Mana karo — isse calls/OTP thag ke paas jayenge", "Code dal kar phone band kar do"], correctIndex: 1, explanation: "Call forwarding wala code tumhari calls thag ko bhej deta hai, OTP bhi usi ko milenge." },
  { id: 16, channel: "sms", message: "\"Aapke account me ₹10,000 cashback aaya hai. Pane ke liye is link par login karo.\"", options: ["Link par login karo", "Bank app khud khol kar balance dekho, link mat kholo", "Link par OTP dalo"], correctIndex: 1, explanation: "Cashback ke link nakli login page par le jate hain. Bank app hamesha khud kholo." },
  { id: 17, channel: "whatsapp", message: "Dukaan par graahak ne 'payment successful' ka screenshot dikhaya aur samaan maanga.", options: ["Screenshot dekh kar samaan de do", "Apne bank app/balance me paise aaye hain ya nahi, khud check karo", "UTR number note karke de do"], correctIndex: 1, explanation: "Screenshot nakli ho sakta hai. Paise aane ka saboot sirf tumhara bank balance hai." },
  { id: 18, channel: "call", message: "\"Aapka credit card reward points expire ho rahe hain. Points cash karne ke liye card number aur CVV bataiye.\"", options: ["Card number aur CVV batao", "Call kaato — bank CVV kabhi nahi maangta", "Sirf card number batao"], correctIndex: 1, explanation: "CVV batate hi card se kharidari ho sakti hai. Bank ye kabhi phone par nahi maangta." },
  { id: 19, channel: "social", message: "\"Work from home job: pehle ₹999 registration fee bharo, phir roz ka kaam milega.\"", options: ["Fee bharo", "Asli naukri fee nahi maangti — mana karo", "Fee bhar kar receipt maango"], correctIndex: 1, explanation: "Registration/joining fee maangne wali job lagbhag hamesha scam hoti hai." },
  { id: 20, channel: "upi", message: "Payment screen par naam 'SBI Refund Support' dikh raha hai, ID hai refund@sbi-support-xyz. Paise bhejne hain?", options: ["Naam SBI ka hai, bhej do", "Mat bhejo — naam nakli rakha ja sakta hai, handle bhi pehchana nahi gaya", "Chhoti rakam bhej kar test karo"], correctIndex: 1, explanation: "Payment screen wala naam bhi nakli ho sakta hai aur bank refund ke liye UPI ID nahi deta. Shak ho to ruko aur verify karo." },
];

export interface SimulatorScore {
  correct: number;
  total: number;
  percent: number;
  grade: string;
  perQuestion: { id: number; correct: boolean; explanation: string }[];
}

export function scoreSimulator(answers: readonly number[]): SimulatorScore {
  const perQuestion = SCAM_SIMULATOR_SCENARIOS.map((s, i) => ({
    id: s.id,
    correct: answers[i] === s.correctIndex,
    explanation: s.explanation,
  }));
  const correct = perQuestion.filter((q) => q.correct).length;
  const total = SCAM_SIMULATOR_SCENARIOS.length;
  const percent = Math.round((correct / total) * 100);
  const grade =
    percent >= 90 ? "Bahut badhiya — scam ki chaalein achhi tarah pehchante ho. Phir bhi asal call par ruko aur verify karo."
    : percent >= 70 ? "Achha hai — kuch chaalein aur seekh lo, khaas karke jinme galti hui."
    : percent >= 50 ? "Aadhi chaalein pakad li. Galat wale jawabon ki vyakhya padho aur parivar ko bhi sikhao."
    : "Abhi khatra zyada hai — har vyakhya dhyaan se padho. Yaad rakho: OTP/PIN kabhi nahi, jaldi ka pressure matlab scam.";
  return { correct, total, percent, grade, perQuestion };
}

/* ======================================================================
 * Features 37–40 — Hindi report, alert digest, behaviour baseline,
 * offline rules pack. All operate on data the app already holds locally;
 * nothing here uploads or phones home.
 * ==================================================================== */

export interface ActivityEntry {
  /** ISO timestamp. */
  at: string;
  /** e.g. "number", "link", "message", "upi", "qr", "app". */
  kind: string;
  verdict: "Safe" | "Suspicious" | "Dangerous";
  score?: number;
  /** Short label, e.g. the number/host checked. Caller decides what is
   *  safe to store — do not store full messages/OTPs here. */
  label?: string;
}

/* ---------------- Feature 37 — Hindi printable report ---------------- */

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const VERDICT_HINDI: Record<RiskAssessment["verdict"], string> = {
  Safe: "कोई खास खतरा नहीं मिला",
  Suspicious: "संदिग्ध — सावधान रहें",
  Dangerous: "खतरा — यह स्कैम लगता है",
};

/** Self-contained printable HTML (Hindi). All interpolated text is escaped.
 *  The UI can print/save it; generating it sends nothing anywhere. */
export function generateHindiReportHtml(input: {
  title?: string;
  generatedAt?: Date;
  assessment: RiskAssessment;
  activity?: readonly ActivityEntry[];
}): string {
  const when = (input.generatedAt ?? new Date()).toLocaleString("hi-IN");
  const title = escapeHtml(input.title ?? "सुरक्षा जाँच रिपोर्ट");
  const reasons = input.assessment.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
  const activityRows = (input.activity ?? []).map((e) =>
    `<tr><td>${escapeHtml(e.at)}</td><td>${escapeHtml(e.kind)}</td>` +
    `<td>${escapeHtml(VERDICT_HINDI[e.verdict])}</td><td>${escapeHtml(e.label ?? "")}</td></tr>`).join("");
  const activitySection = activityRows
    ? `<h2>हाल की जाँच</h2><table><thead><tr><th>समय</th><th>प्रकार</th><th>परिणाम</th><th>विवरण</th></tr></thead><tbody>${activityRows}</tbody></table>`
    : "";
  return `<!DOCTYPE html>
<html lang="hi">
<head>
<meta charset="utf-8">
<title>${title}</title>
<style>
  body { font-family: sans-serif; margin: 2rem; line-height: 1.6; color: #111; }
  h1 { font-size: 1.5rem; } .score { font-size: 2rem; font-weight: bold; }
  table { border-collapse: collapse; width: 100%; }
  th, td { border: 1px solid #999; padding: 0.4rem 0.6rem; text-align: left; }
  .note { background: #fff7e0; border: 1px solid #d9b23a; padding: 0.8rem; }
  @media print { body { margin: 1rem; } }
</style>
</head>
<body>
<h1>${title}</h1>
<p>रिपोर्ट का समय: ${escapeHtml(when)}</p>
<p class="score">जोखिम स्कोर: ${input.assessment.score}/100</p>
<p><strong>परिणाम:</strong> ${escapeHtml(VERDICT_HINDI[input.assessment.verdict])}</p>
<h2>कारण</h2>
<ul>${reasons}</ul>
${activitySection}
<div class="note">
  <p><strong>यदि पैसे गए हों तो तुरंत 1930 पर कॉल करें</strong> और अपने बैंक को भी बताएं।
  शिकायत <strong>cybercrime.gov.in</strong> पर दर्ज होती है।</p>
  <p>यह रिपोर्ट डिवाइस पर बने नियमों (rules) से बनी है — यह किसी सरकारी या बैंक की आधिकारिक पुष्टि नहीं है।</p>
</div>
</body>
</html>`;
}

/* ---------------- Feature 38 — Daily alert digest ---------------- */

export interface AlertDigest {
  date: string; // YYYY-MM-DD (local)
  total: number;
  byVerdict: Record<ActivityEntry["verdict"], number>;
  byKind: Record<string, number>;
  dangerousLabels: string[];
  summaryLines: string[];
}

/** Summarise one day's activity log. Pure counting — no new detection. */
export function summariseAlertDigest(
  entries: readonly ActivityEntry[],
  date: Date = new Date(),
): AlertDigest {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  const dateKey = `${y}-${m}-${d}`;
  const todays = entries.filter((e) => {
    const t = new Date(e.at);
    return !Number.isNaN(t.getTime()) &&
      t.getFullYear() === y && t.getMonth() === date.getMonth() && t.getDate() === date.getDate();
  });
  const byVerdict: Record<ActivityEntry["verdict"], number> = { Safe: 0, Suspicious: 0, Dangerous: 0 };
  const byKind: Record<string, number> = {};
  const dangerousLabels: string[] = [];
  for (const e of todays) {
    byVerdict[e.verdict]++;
    byKind[e.kind] = (byKind[e.kind] ?? 0) + 1;
    if (e.verdict === "Dangerous" && e.label) dangerousLabels.push(e.label);
  }
  const summaryLines: string[] = [];
  if (todays.length === 0) {
    summaryLines.push("Aaj koi check nahi hua.");
  } else {
    summaryLines.push(`Aaj kul ${todays.length} check hue: ${byVerdict.Dangerous} khatarnak, ${byVerdict.Suspicious} shak wale, ${byVerdict.Safe} theek.`);
    if (byVerdict.Dangerous > 0) {
      summaryLines.push("Khatarnak wale number/link ko block karo aur Chakshu (sancharsaathi.gov.in) par report karo. Paisa gaya ho to 1930 par call karo.");
    }
    const topKind = Object.entries(byKind).sort((a, b) => b[1] - a[1])[0];
    if (topKind) summaryLines.push(`Sabse zyada check: ${topKind[0]} (${topKind[1]} baar).`);
  }
  return { date: dateKey, total: todays.length, byVerdict, byKind, dangerousLabels, summaryLines };
}

/* ---------------- Feature 39 — Behaviour baseline (local only) ---------------- */

export const BEHAVIOUR_PRIVACY_NOTE =
  "Ye baseline sirf is device par banta hai — check history kahin bheji nahi jati. Isse sirf ajeeb pattern par dhyaan dilaya jata hai, koi faisla nahi liya jata.";

export interface BehaviourBaseline {
  totalChecks: number;
  byVerdict: Record<ActivityEntry["verdict"], number>;
  /** 24 buckets, index = local hour. */
  byHour: number[];
  busiestHour: number | null;
  anomalyNotes: string[];
  privacyNote: string;
}

/** Baseline + simple anomaly notes from local check history.
 *  Anomalies are prompts to look closer, not accusations: a burst of
 *  dangerous results usually means a scam campaign is targeting the user. */
export function analyseBehaviour(entries: readonly ActivityEntry[]): BehaviourBaseline {
  const byVerdict: Record<ActivityEntry["verdict"], number> = { Safe: 0, Suspicious: 0, Dangerous: 0 };
  const byHour = Array(24).fill(0) as number[];
  const dangerousByHour = Array(24).fill(0) as number[];
  let valid = 0;
  for (const e of entries) {
    const t = new Date(e.at);
    if (Number.isNaN(t.getTime())) continue;
    valid++;
    byVerdict[e.verdict]++;
    byHour[t.getHours()]++;
    if (e.verdict === "Dangerous") dangerousByHour[t.getHours()]++;
  }
  const busiestHour = valid === 0 ? null : byHour.indexOf(Math.max(...byHour));
  const anomalyNotes: string[] = [];

  const maxDangerousInHour = Math.max(...dangerousByHour);
  if (maxDangerousInHour >= 3) {
    const hour = dangerousByHour.indexOf(maxDangerousInHour);
    anomalyNotes.push(
      `Ek hi ghante (${hour}:00 ke aas-paas) me ${maxDangerousInHour} khatarnak check hue — ho sakta hai koi scam campaign aapko target kar raha ho. Anjaan call/link se khaas savdhaan raho.`);
  }
  const lateNight = byHour.slice(0, 5).reduce((a, b) => a + b, 0);
  if (valid >= 10 && lateNight / valid > 0.3) {
    anomalyNotes.push(
      "Bahut se check raat ko (12–5 baje) hue hain. Thake hue samay me scam pehchanna mushkil hota hai — raat ko paisa/OTP wala faisla subah tak taal do.");
  }
  if (valid >= 10 && byVerdict.Dangerous / valid > 0.4) {
    anomalyNotes.push(
      "Check kiye gaye mamlo me khatarnak ka hissa bahut zyada hai — number/link parivar ke saath share karke unhe bhi savdhaan karo, aur scam number report karo.");
  }
  if (anomalyNotes.length === 0 && valid > 0) {
    anomalyNotes.push("Koi ajeeb pattern nahi dikha.");
  }
  return { totalChecks: valid, byVerdict, byHour, busiestHour, anomalyNotes, privacyNote: BEHAVIOUR_PRIVACY_NOTE };
}

/* ---------------- Feature 40 — Offline rules pack ----------------
 * Bundled, versioned description of the local rules. Update *checking*
 * here is shape + version + freshness only. Verifying a downloaded
 * pack's signature is deliberately Rust-side (native code) — this layer
 * must never claim a pack is authentic. */

export interface RulesPackRule {
  id: string;
  category: "scam-text" | "url" | "number" | "app" | "upi" | "courier";
  /** Human-readable summary of what the rule looks for (not executable). */
  summary: string;
}

export interface RulesPack {
  version: string;
  issuedAt: string; // ISO date
  rules: RulesPackRule[];
}

export const OFFLINE_RULES_PACK: RulesPack = {
  version: "0.4.0",
  issuedAt: "2026-12-27",
  rules: [
    { id: "otp_request", category: "scam-text", summary: "OTP/PIN/CVV share karne ko kehna" },
    { id: "digital_arrest", category: "scam-text", summary: "Digital arrest / video-call giraftari ki dhamki" },
    { id: "trai_sim_threat", category: "scam-text", summary: "TRAI ke naam par SIM band karne ki dhamki" },
    { id: "bank_officer_call", category: "scam-text", summary: "Bank officer bankar OTP/KYC maangna" },
    { id: "upi_collect", category: "upi", summary: "Paise pane ke liye UPI PIN/approve karwana" },
    { id: "courier_customs", category: "courier", summary: "Parcel/customs fee ke naam par paisa maangna" },
    { id: "job_task_fraud", category: "scam-text", summary: "Job/task ke naam par deposit ya pakki kamai ka waada" },
    { id: "investment_group", category: "scam-text", summary: "Guaranteed return / paisa double ka waada" },
    { id: "lookalike_brand", category: "url", summary: "Bank/company ke naam jaisi nakli website" },
    { id: "impersonation_international", category: "number", summary: "Videshi number se adhikari bankar call" },
    { id: "brand_name_unofficial_package", category: "app", summary: "Bank naam wala app, lekin package id official nahi" },
    { id: "upi_brand_claim_unknown_handle", category: "upi", summary: "Bank/support naam wali UPI ID, anjaan handle" },
  ],
};

/** Shape of a remote rules-pack manifest. `signature` is verified by the
 *  Rust side before any pack is applied; here we only check presence. */
export interface RulesManifest {
  version: string;
  issuedAt: string;
  sha256?: string;
  signature?: string;
}

/** Compare dotted numeric versions. Returns >0 if a>b, <0 if a<b, 0 if equal.
 *  Non-numeric suffixes (e.g. "-beta") are ignored for ordering. */
export function compareVersions(a: string, b: string): number {
  const parse = (v: string) => v.split("-")[0].split(".").map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

export interface RulesUpdateCheck {
  updateAvailable: boolean;
  /** Shape/freshness only — NOT authenticity. Signature check is Rust-side. */
  manifestShapeValid: boolean;
  localVersion: string;
  remoteVersion?: string;
  /** Days since the local pack was issued. */
  localAgeDays: number;
  stale: boolean;
  reason: string;
}

export function checkRulesUpdate(
  local: RulesPack,
  manifest: unknown,
  now: Date = new Date(),
  staleAfterDays = 90,
): RulesUpdateCheck {
  const issued = new Date(local.issuedAt);
  const localAgeDays = Number.isNaN(issued.getTime())
    ? Number.POSITIVE_INFINITY
    : Math.max(0, Math.floor((now.getTime() - issued.getTime()) / 86_400_000));
  const stale = localAgeDays > staleAfterDays;

  const m = manifest as Partial<RulesManifest> | null;
  const shapeValid = !!m && typeof m === "object" &&
    typeof m.version === "string" && /^\d+(\.\d+){1,3}/.test(m.version) &&
    typeof m.issuedAt === "string" && !Number.isNaN(new Date(m.issuedAt).getTime());

  if (!shapeValid) {
    return {
      updateAvailable: false, manifestShapeValid: false,
      localVersion: local.version, localAgeDays, stale,
      reason: "Update ki jaankari (manifest) sahi format me nahi hai — maujooda offline rules hi chalte rahenge.",
    };
  }
  const remote = m as RulesManifest;
  const newer = compareVersions(remote.version, local.version) > 0;
  return {
    updateAvailable: newer,
    manifestShapeValid: true,
    localVersion: local.version,
    remoteVersion: remote.version,
    localAgeDays,
    stale,
    reason: newer
      ? `Naya rules pack v${remote.version} uplabdh hai. Lagane se pehle signature ki jaanch app ke native (Rust) hisse me hogi.`
      : stale
        ? `Rules pack ${localAgeDays} din purana hai aur naya version nahi mila — internet milne par update check karo.`
        : "Rules pack up-to-date hai.",
  };
}
