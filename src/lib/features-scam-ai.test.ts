import { describe, expect, it } from "vitest";
import {
  analyseBehaviour,
  askAssistant,
  assessDeepfakeVideo,
  assessInvestmentOffer,
  checkCourierScam,
  checkFakeApp,
  checkRulesUpdate,
  checkScamNumber,
  checkScreenshotText,
  codeWordQuizReducer,
  compareVersions,
  createCodeWordQuiz,
  DAILY_SCAM_ALERTS,
  getDailyScamAlert,
  generateHindiReportHtml,
  normaliseSeniorMode,
  OCR_TESSERACT_CONFIG,
  OFFLINE_RULES_PACK,
  SAMPLE_REPORTED_NUMBERS,
  SCAM_GUIDES_V4,
  SCAM_SIMULATOR_SCENARIOS,
  scoreSimulator,
  seniorModePreset,
  speakHindi,
  spokenVerdict,
  summariseAlertDigest,
  unmaskQrPayload,
  verifyUpiId,
  type ActivityEntry,
} from "./features-scam-ai";
import { evaluateRisk } from "./risk";

describe("1 scam number checker", () => {
  it("seed reported list is empty (no fake national DB)", () => {
    expect(SAMPLE_REPORTED_NUMBERS).toHaveLength(0);
  });
  it("1930 is recognised as official helpline, Safe", () => {
    const r = checkScamNumber("1930");
    expect(r.kind).toBe("official-helpline");
    expect(r.assessment.verdict).toBe("Safe");
  });
  it("international number + TRAI context is Dangerous", () => {
    const r = checkScamNumber("+92 300 1234567", { context: "Main TRAI se bol raha hoon, SIM band ho jayega" });
    expect(r.kind).toBe("international");
    expect(r.assessment.verdict).toBe("Dangerous");
  });
  it("user-reported number is flagged; normalisation matches formats", () => {
    const r = checkScamNumber("098765 43210", { userReported: ["+91-98765-43210"] });
    expect(r.normalized).toBe("+919876543210");
    expect(r.assessment.verdict).not.toBe("Safe");
  });
  it("140 series is telemarketing, 1800 is tollfree, plain mobile is not condemned", () => {
    expect(checkScamNumber("14012345678").kind).toBe("telemarketing-140");
    expect(checkScamNumber("18001234567").kind).toBe("tollfree-1800");
    const mobile = checkScamNumber("9876543210");
    expect(mobile.kind).toBe("indian-mobile");
    expect(mobile.assessment.verdict).toBe("Safe");
  });
});

describe("2 fake app detector", () => {
  it("official Paytm package is recognised", () => {
    const r = checkFakeApp({ name: "Paytm", packageId: "net.one97.paytm" });
    expect(r.officialPackage).toBe(true);
    expect(r.assessment.verdict).toBe("Safe");
  });
  it("bank name with unofficial package is Dangerous", () => {
    const r = checkFakeApp({ name: "SBI YONO KYC Update", packageId: "com.free.sbiyono.update" });
    expect(r.matchedBrand).toContain("SBI");
    expect(r.assessment.verdict).toBe("Dangerous");
  });
  it("look-alike spelling and APK source are flagged", () => {
    expect(checkFakeApp({ name: "Paytrn Wallet" }).assessment.verdict).not.toBe("Safe");
    expect(checkFakeApp({ name: "Fast Loan", source: "whatsapp" }).assessment.verdict).not.toBe("Safe");
  });
  it("unrelated app is not condemned", () => {
    expect(checkFakeApp({ name: "Photo Editor Pro", packageId: "com.example.photoeditor" }).assessment.verdict).toBe("Safe");
  });
});

describe("3/6/7 guides data", () => {
  it("three guides with official links only", () => {
    expect(SCAM_GUIDES_V4.map((g) => g.feature).sort()).toEqual([3, 6, 7]);
    for (const g of SCAM_GUIDES_V4) {
      expect(g.steps.length).toBeGreaterThanOrEqual(4);
      expect(g.checklist.length).toBeGreaterThanOrEqual(3);
      for (const l of g.officialLinks) {
        expect(l.url).toMatch(/cybercrime\.gov\.in|uidai\.gov\.in|sancharsaathi\.gov\.in|tel:1930/);
      }
    }
  });
});

describe("4 job/investment scam calculator", () => {
  it("doubling in 30 days annualises absurdly and is Dangerous", () => {
    const r = assessInvestmentOffer({ amountInr: 10000, promisedTotalInr: 20000, days: 30, guaranteed: true });
    expect(r.valid).toBe(true);
    expect(r.annualisedSimplePercent).toBeGreaterThan(1000);
    expect(r.assessment.verdict).toBe("Dangerous");
    expect(r.redFlags.length).toBeGreaterThan(0);
  });
  it("FD-like return is not condemned but not endorsed either", () => {
    const r = assessInvestmentOffer({ amountInr: 100000, promisedTotalInr: 107000, days: 365 });
    expect(r.annualisedSimplePercent).toBeCloseTo(7, 0);
    expect(r.assessment.verdict).toBe("Safe");
    expect(r.verdict).toContain("verify");
  });
  it("upfront fee and invalid input handled", () => {
    const fee = assessInvestmentOffer({ amountInr: 5000, promisedTotalInr: 6000, days: 365, upfrontFeeInr: 999 });
    expect(fee.assessment.verdict).not.toBe("Safe");
    expect(assessInvestmentOffer({ amountInr: 0, promisedTotalInr: 10, days: 10 }).valid).toBe(false);
  });
});

describe("5 courier/customs scam checker", () => {
  it("FedEx customs fee message is Dangerous (EN)", () => {
    const r = checkCourierScam("FedEx: your parcel is held at customs. Pay customs duty fee via this UPI link immediately.");
    expect(r.assessment.verdict).toBe("Dangerous");
    expect(r.matchedPatterns.length).toBeGreaterThan(0);
  });
  it("Hindi parcel/Aadhaar scare is flagged", () => {
    const r = checkCourierScam("Aapka parcel customs me roka gaya hai, parcel par aapka aadhaar juda hai. Clearance fee bharo.");
    expect(r.assessment.verdict).not.toBe("Safe");
  });
  it("genuine delivery note stays Safe", () => {
    const r = checkCourierScam("Your order will be delivered tomorrow between 10am and 1pm. Track it in the app.");
    expect(r.assessment.verdict).toBe("Safe");
  });
});

describe("8 UPI ID verifier", () => {
  it("known handle resolves to app/bank", () => {
    const r = verifyUpiId("rahul.sharma@okhdfcbank", "Rahul Sharma");
    expect(r.formatValid).toBe(true);
    expect(r.handleInfo?.bank).toBe("HDFC Bank");
    expect(r.assessment.verdict).toBe("Safe");
    expect(r.checklist.length).toBeGreaterThan(2);
  });
  it("PhonePe handle and bad format", () => {
    expect(verifyUpiId("9876543210@ybl").handleInfo?.app).toBe("PhonePe");
    expect(verifyUpiId("not-an-upi-id").formatValid).toBe(false);
  });
  it("brand/support claim on unknown handle is flagged", () => {
    const r = verifyUpiId("sbi.refund.support@xyzpay");
    expect(r.assessment.verdict).not.toBe("Safe");
  });
});

describe("9 QR unmasker", () => {
  it("UPI QR says who gets paid and how much", () => {
    const r = unmaskQrPayload("upi://pay?pa=shop@okaxis&pn=Kirana%20Store&am=250&cu=INR");
    expect(r.kind).toBe("upi");
    expect(r.summary).toContain("250");
    expect(r.details.payeeVpa).toBe("shop@okaxis");
  });
  it("open Wi-Fi QR is flagged; WPA Wi-Fi explained", () => {
    const open = unmaskQrPayload("WIFI:T:nopass;S:Free Railway WiFi;;");
    expect(open.kind).toBe("wifi");
    expect(open.assessment.verdict).not.toBe("Safe");
    const wpa = unmaskQrPayload("WIFI:T:WPA;S:HomeNet;P:secret123;;");
    expect(wpa.summary).toContain("HomeNet");
  });
  it("tel, sms, url and text payloads classified", () => {
    expect(unmaskQrPayload("tel:+919876543210").kind).toBe("tel");
    expect(unmaskQrPayload("SMSTO:56767:OTP 123456").assessment.verdict).not.toBe("Safe");
    expect(unmaskQrPayload("https://sbi-kyc-update.xyz/login").assessment.verdict).toBe("Dangerous");
    expect(unmaskQrPayload("Kal milte hain").kind).toBe("text");
    expect(unmaskQrPayload("  ").kind).toBe("empty");
  });
});

describe("10 daily scam alert", () => {
  it("30 alerts, deterministic by date, rotates", () => {
    expect(DAILY_SCAM_ALERTS).toHaveLength(30);
    const a = getDailyScamAlert(new Date(2026, 11, 27));
    const b = getDailyScamAlert(new Date(2026, 11, 27, 23, 59));
    const c = getDailyScamAlert(new Date(2026, 11, 28));
    expect(a.id).toBe(b.id);
    expect(c.id).not.toBe(a.id);
  });
});

describe("31 voice-clone code-word quiz", () => {
  it("no code word set -> not-set guidance", () => {
    expect(createCodeWordQuiz(false).phase).toBe("not-set");
  });
  it("all correct passes; wrong code word fails immediately", () => {
    let s = createCodeWordQuiz(true);
    s = codeWordQuizReducer(s, { type: "start" });
    s = codeWordQuizReducer(s, { type: "answer", correct: true });
    s = codeWordQuizReducer(s, { type: "answer", correct: true });
    s = codeWordQuizReducer(s, { type: "answer", correct: true });
    expect(s.phase).toBe("passed");

    let f = createCodeWordQuiz(true);
    f = codeWordQuizReducer(f, { type: "start" });
    f = codeWordQuizReducer(f, { type: "answer", correct: false });
    expect(f.phase).toBe("failed");
  });
});

describe("32 Hinglish assistant (offline rules)", () => {
  it("routes OTP, money-gone and UPI questions", () => {
    expect(askAssistant("bank wala OTP maang raha hai, dun kya?").intent).toBe("otp");
    const gone = askAssistant("mera paisa gaya, scam ho gaya");
    expect(gone.intent).toBe("money-gone");
    expect(gone.answer).toContain("1930");
    expect(askAssistant("refund ke liye UPI PIN dalun?").suggestedChecker).toBe("qr-unmasker");
  });
  it("fallback is honest about being rules, not an LLM", () => {
    const r = askAssistant("aaj mausam kaisa hai");
    expect(r.intent).toBe("fallback");
    expect(r.disclaimer).toContain("LLM nahi");
  });
});

describe("33 deepfake video metadata check", () => {
  it("forwarded low-bitrate clip flags with low confidence and limits", () => {
    const r = assessDeepfakeVideo({
      fileName: "VID-20261227-WA0001.mp4", sizeBytes: 400_000, mimeType: "video/mp4",
      durationSec: 60, source: "whatsapp-forward",
    });
    expect(r.flags.length).toBeGreaterThan(0);
    expect(r.confidence).toBeLessThanOrEqual(0.3);
    expect(r.limits).toContain("pakka nahi");
    expect(r.checklist.length).toBeGreaterThanOrEqual(4);
  });
  it("clean metadata produces no flags but still no authenticity claim", () => {
    const r = assessDeepfakeVideo({
      fileName: "birthday.mp4", sizeBytes: 50_000_000, mimeType: "video/mp4",
      durationSec: 60, width: 1920, height: 1080, hasAudio: true, source: "direct-recording",
    });
    expect(r.flags).toHaveLength(0);
    expect(r.assessment.verdict).toBe("Safe");
  });
});

describe("34 screenshot OCR text checker", () => {
  it("fake payment-success screenshot is flagged", () => {
    const r = checkScreenshotText("Payment Successful ₹5,000 UTR 123456789012", "ocr");
    expect(r.assessment.verdict).not.toBe("Safe");
    expect(r.notes.join(" ")).toContain("OCR");
  });
  it("scam text inside screenshot reuses the Brain", () => {
    expect(checkScreenshotText("Apna OTP share karo, account band ho jayega").assessment.verdict).toBe("Dangerous");
  });
  it("OCR config is lazy + online-first-use, no execution", () => {
    expect(OCR_TESSERACT_CONFIG.lazyLoad).toBe(true);
    expect(OCR_TESSERACT_CONFIG.onlineFirstUseNote).toContain("internet");
  });
});

describe("35 Hindi voice + senior mode", () => {
  it("speakHindi is guarded where speechSynthesis is absent", () => {
    const r = speakHindi("Savdhaan raho");
    expect(r.lang).toBe("hi-IN");
    expect(typeof r.spoken).toBe("boolean"); // Node: false, browser: true
  });
  it("spoken verdict and senior preset/normalisation", () => {
    const danger = evaluateRisk([{ agent: "web", kind: "x", severity: 95, confidence: 0.95, evidence: "OTP maanga gaya." }]);
    expect(spokenVerdict(danger)).toContain("Khatra");
    expect(seniorModePreset().fontScale).toBeGreaterThan(1);
    expect(normaliseSeniorMode({ fontScale: 99 }).fontScale).toBeLessThanOrEqual(1.6);
  });
});

describe("36 scam practice simulator", () => {
  it("20 scenarios, perfect score and zero score", () => {
    expect(SCAM_SIMULATOR_SCENARIOS).toHaveLength(20);
    const perfect = scoreSimulator(SCAM_SIMULATOR_SCENARIOS.map((s) => s.correctIndex));
    expect(perfect.percent).toBe(100);
    const zero = scoreSimulator(SCAM_SIMULATOR_SCENARIOS.map((s) => (s.correctIndex + 1) % s.options.length));
    expect(zero.correct).toBe(0);
    expect(zero.perQuestion[0].explanation.length).toBeGreaterThan(10);
  });
});

const sampleActivity: ActivityEntry[] = [
  { at: "2026-12-27T10:15:00", kind: "number", verdict: "Dangerous", label: "+92…" },
  { at: "2026-12-27T10:20:00", kind: "link", verdict: "Dangerous", label: "sbi-kyc.xyz" },
  { at: "2026-12-27T10:25:00", kind: "message", verdict: "Dangerous" },
  { at: "2026-12-27T11:00:00", kind: "upi", verdict: "Safe" },
  { at: "2026-12-26T11:00:00", kind: "upi", verdict: "Safe" },
];

describe("37 Hindi report HTML", () => {
  it("printable Hindi HTML with score, reasons, 1930 and escaping", () => {
    const assessment = evaluateRisk([
      { agent: "web", kind: "x", severity: 90, confidence: 0.9, evidence: "<script>alert(1)</script>" },
    ]);
    const html = generateHindiReportHtml({ assessment, activity: sampleActivity, generatedAt: new Date(2026, 11, 27) });
    expect(html).toContain('lang="hi"');
    expect(html).toContain("1930");
    expect(html).toContain("cybercrime.gov.in");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
  });
});

describe("38 alert digest", () => {
  it("counts only the requested day", () => {
    const d = summariseAlertDigest(sampleActivity, new Date(2026, 11, 27));
    expect(d.total).toBe(4);
    expect(d.byVerdict.Dangerous).toBe(3);
    expect(d.dangerousLabels).toContain("sbi-kyc.xyz");
    expect(d.summaryLines.join(" ")).toContain("1930");
  });
  it("empty day summarises cleanly", () => {
    expect(summariseAlertDigest([], new Date(2026, 11, 27)).total).toBe(0);
  });
});

describe("39 behaviour baseline", () => {
  it("burst of dangerous checks in one hour is noted, privacy labelled", () => {
    const b = analyseBehaviour(sampleActivity);
    expect(b.totalChecks).toBe(5);
    expect(b.byHour).toHaveLength(24);
    expect(b.anomalyNotes.join(" ")).toContain("khatarnak");
    expect(b.privacyNote).toContain("device");
  });
});

describe("40 offline rules pack", () => {
  it("bundled pack is versioned with rules", () => {
    expect(OFFLINE_RULES_PACK.rules.length).toBeGreaterThan(5);
    expect(compareVersions("0.4.0", "0.3.9")).toBeGreaterThan(0);
    expect(compareVersions("1.0.0", "1.0.0")).toBe(0);
  });
  it("newer manifest -> update available; junk manifest rejected; staleness", () => {
    const now = new Date(2026, 11, 27);
    const newer = checkRulesUpdate(OFFLINE_RULES_PACK, { version: "0.5.0", issuedAt: "2026-12-27" }, now);
    expect(newer.updateAvailable).toBe(true);
    expect(newer.reason).toContain("signature");
    const junk = checkRulesUpdate(OFFLINE_RULES_PACK, { version: "latest" }, now);
    expect(junk.manifestShapeValid).toBe(false);
    expect(junk.updateAvailable).toBe(false);
    const stale = checkRulesUpdate(OFFLINE_RULES_PACK, { version: "0.4.0", issuedAt: "2026-12-27" }, new Date(2027, 6, 1));
    expect(stale.stale).toBe(true);
  });
});
