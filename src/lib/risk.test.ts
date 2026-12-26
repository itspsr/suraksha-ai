import { describe, expect, it } from "vitest";
import { checkQrPayload, checkScamText, checkUrl, evaluateRisk, parseUpiPayload, passwordStrength } from "./risk";

describe("Brain scoring", () => {
  it("no signals -> Safe/allow, score 0", () => {
    const r = evaluateRisk([]);
    expect(r.score).toBe(0);
    expect(r.verdict).toBe("Safe");
    expect(r.action).toBe("allow");
  });
  it("confirmed hash match -> Dangerous/quarantine for files", () => {
    const r = evaluateRisk([
      { agent: "scan", kind: "hash_match", severity: 99, confidence: 0.999, evidence: "Known malware hash", targetKind: "file" },
    ]);
    expect(r.score).toBeGreaterThanOrEqual(95);
    expect(r.verdict).toBe("Dangerous");
    expect(r.action).toBe("quarantine");
  });
  it("many weak signals combine but never exceed 100", () => {
    const weak = Array.from({ length: 20 }, (_, i) => ({
      agent: "scan" as const, kind: `h${i}`, severity: 30, confidence: 0.5, evidence: "weak",
    }));
    const r = evaluateRisk(weak);
    expect(r.score).toBeLessThanOrEqual(100);
    expect(r.score).toBeGreaterThan(30);
  });
  it("single medium signal -> Suspicious/warn", () => {
    const r = evaluateRisk([{ agent: "web", kind: "x", severity: 60, confidence: 0.8, evidence: "e" }]);
    expect(r.verdict).toBe("Suspicious");
    expect(r.action).toBe("warn");
  });
});

describe("scam text checker (local rules)", () => {
  it("flags OTP request in Hinglish", () => {
    const r = checkScamText("Sir, apna OTP batao, account verify karna hai");
    expect(r.score).toBeGreaterThanOrEqual(70);
  });
  it("flags UPI collect trick", () => {
    const r = checkScamText("Paise pane ke liye UPI PIN dalo aur approve karo");
    expect(r.verdict).not.toBe("Safe");
  });
  it("clean message stays Safe", () => {
    const r = checkScamText("Kal subah 10 baje milte hain, chai meri taraf se");
    expect(r.verdict).toBe("Safe");
  });
});

describe("URL checker (local rules)", () => {
  it("flags look-alike bank domain", () => {
    expect(checkUrl("https://sbi-kyc-update.xyz/login").verdict).toBe("Dangerous");
  });
  it("official domain with https is Safe", () => {
    expect(checkUrl("https://www.onlinesbi.sbi/").verdict).toBe("Safe");
  });
  it("flags raw IP + http", () => {
    expect(checkUrl("http://192.168.1.5/login").score).toBeGreaterThanOrEqual(70);
  });
});

describe("password strength", () => {
  it("weak vs strong", () => {
    expect(passwordStrength("1234").score).toBeLessThan(passwordStrength("Tr0ub4dor&3xtra-Long!").score);
  });
});

describe("new scam rules", () => {
  it("flags digital arrest (English + Hinglish)", () => {
    expect(checkScamText("This is CBI, you are under digital arrest, stay on video call").verdict).toBe("Dangerous");
    expect(checkScamText("Main police officer hu, aapke naam arrest warrant hai, video call par raho").score).toBeGreaterThanOrEqual(70);
  });
  it("flags courier/customs seizure fee", () => {
    expect(checkScamText("Your parcel is seized by customs, pay clearance fee to release").verdict).not.toBe("Safe");
    expect(checkScamText("FedEx parcel roka gaya hai, customs duty bharo").score).toBeGreaterThanOrEqual(60);
  });
  it("flags job/task fraud", () => {
    expect(checkScamText("Work from home part time job, earn Rs 3000 per day, registration fee 499").verdict).not.toBe("Safe");
    expect(checkScamText("Telegram task complete karo, roz kamai hogi, pehle deposit karo").score).toBeGreaterThanOrEqual(60);
  });
  it("flags investment group guaranteed returns", () => {
    expect(checkScamText("Join our WhatsApp group for stock tips, guaranteed return double money").verdict).not.toBe("Safe");
    expect(checkScamText("Nivesh karo, pakka munafa milega").score).toBeGreaterThanOrEqual(60);
  });
  it("ordinary job/investment talk stays Safe", () => {
    expect(checkScamText("Kal interview hai, naukri ke liye resume bheja hai").verdict).toBe("Safe");
    expect(checkScamText("Mutual fund me SIP shuru ki hai, long term ke liye").verdict).toBe("Safe");
  });
});

describe("UPI payload parser", () => {
  it("extracts pa/pn/am/tn/cu", () => {
    const u = parseUpiPayload("upi://pay?pa=chaipoint@okhdfc&pn=Chai%20Point&am=120.50&cu=INR&tn=chai");
    expect(u.isUpi).toBe(true);
    expect(u.payeeVpa).toBe("chaipoint@okhdfc");
    expect(u.payeeName).toBe("Chai Point");
    expect(u.amount).toBe(120.5);
    expect(u.currency).toBe("INR");
    expect(u.note).toBe("chai");
  });
  it("prefilled amount warns but matching name/VPA is not Dangerous", () => {
    const u = parseUpiPayload("upi://pay?pa=chaipoint@okhdfc&pn=Chai%20Point&am=120");
    expect(u.warnings.some((w) => w.includes("₹120"))).toBe(true);
    expect(u.assessment.verdict).not.toBe("Dangerous");
  });
  it("no amount + matching name -> Safe, no warnings", () => {
    const u = parseUpiPayload("upi://pay?pa=pratikkumar@okaxis&pn=Pratik%20Kumar");
    expect(u.warnings).toEqual([]);
    expect(u.assessment.verdict).toBe("Safe");
  });
  it("phone-number VPA with a name is not a mismatch", () => {
    const u = parseUpiPayload("upi://pay?pa=9876543210@paytm&pn=Pratik%20Kumar");
    expect(u.assessment.signals.some((s) => s.kind === "upi_name_vpa_mismatch")).toBe(false);
  });
  it("brand name with personal VPA is a strong mismatch", () => {
    const u = parseUpiPayload("upi://pay?pa=rahul123@paytm&pn=SBI%20Bank&am=4999");
    expect(u.assessment.signals.some((s) => s.kind === "upi_name_vpa_mismatch")).toBe(true);
    expect(u.assessment.verdict).toBe("Dangerous");
  });
  it("collect/refund language in note is Dangerous", () => {
    const u = parseUpiPayload("upi://pay?pa=refunddesk@okicici&pn=Refund%20Desk&am=2000&tn=cashback%20claim");
    expect(u.assessment.signals.some((s) => s.kind === "upi_collect_language")).toBe(true);
    expect(u.assessment.verdict).toBe("Dangerous");
  });
  it("missing payee and bad VPA are flagged", () => {
    expect(parseUpiPayload("upi://pay?pn=Someone&am=10").assessment.signals.some((s) => s.kind === "upi_missing_payee")).toBe(true);
    expect(parseUpiPayload("upi://pay?pa=notavpa&am=10").assessment.signals.some((s) => s.kind === "upi_bad_vpa")).toBe(true);
  });
  it("non-UPI text -> isUpi false", () => {
    expect(parseUpiPayload("hello bhai").isUpi).toBe(false);
  });
});

describe("QR payload checker", () => {
  it("routes UPI, URL, text, empty", () => {
    expect(checkQrPayload("upi://pay?pa=a@okaxis&pn=A").kind).toBe("upi");
    expect(checkQrPayload("https://sbi-kyc-update.xyz/login").kind).toBe("url");
    expect(checkQrPayload("https://sbi-kyc-update.xyz/login").assessment.verdict).toBe("Dangerous");
    expect(checkQrPayload("www.example.com").kind).toBe("url");
    expect(checkQrPayload("apna OTP batao").kind).toBe("text");
    expect(checkQrPayload("  ").kind).toBe("empty");
    expect(checkQrPayload("").assessment.verdict).toBe("Safe");
  });
  it("UPI QR inside a scam message combines signals", () => {
    const r = checkQrPayload("Refund pane ke liye is QR ko scan karke PIN dalo upi://pay?pa=x123@paytm&am=5000");
    expect(r.kind).toBe("upi");
    expect(r.assessment.verdict).toBe("Dangerous");
  });
  it("clean text QR stays Safe", () => {
    expect(checkQrPayload("WiFi password: chai1234").assessment.verdict).toBe("Safe");
  });
});
