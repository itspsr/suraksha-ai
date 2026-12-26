import { describe, expect, it } from "vitest";
import { checkScamText, checkUrl, evaluateRisk, passwordStrength } from "./risk";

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
