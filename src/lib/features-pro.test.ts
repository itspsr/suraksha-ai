import { describe, expect, it } from "vitest";
import type { FamilyMember } from "./family";
import {
  FAMILY_SERVER_SYNC,
  GROUP_CHECKLIST,
  I18N_STRINGS,
  PRO_CONFIG,
  TEST_ONLY_LICENSE_KEYPAIR,
  WORKSHOP_OUTLINE,
  activatePro,
  addDukaanEntry,
  base32Decode,
  base32Encode,
  base64UrlDecode,
  base64UrlEncode,
  decodeFamilyShareLink,
  dukaanCsv,
  dukaanDailySummary,
  encodeFamilyShareLink,
  exportFamilyStatus,
  formatLicenseKey,
  generatePosterHtml,
  generateSafariContentBlockerRules,
  issueLicenseKey,
  mergeFamilyStatus,
  missingI18nKeys,
  normalizeDomain,
  parseFamilyStatus,
  parseLicenseKey,
  proActivationState,
  resolveLanguage,
  safariContentBlockerJson,
  t,
  updateDukaanStatus,
  verifyLicenseKey,
  type DukaanEntry,
  type LicensePayload,
} from "./features-pro";

const member = (id: string, name: string, checks: FamilyMember["checks"] = []): FamilyMember => ({
  id,
  name,
  addedAt: "2026-12-01T10:00:00.000Z",
  checks,
});
const check = (at: string, score = 90) =>
  ({ at, kind: "message-check", score, verdict: "Dangerous" as const });

describe("41 family sync (manual export/import)", () => {
  it("round-trips export -> JSON -> parse", () => {
    const bundle = exportFamilyStatus([member("a", "Papa", [check("2026-12-20T10:00:00.000Z")])], { set: true, setAt: "2026-12-01T00:00:00.000Z" }, { deviceLabel: "Papa ka phone" });
    expect(bundle.version).toBe(1);
    expect(bundle.sync.serverSync).toBe("roadmap");
    const parsed = parseFamilyStatus(JSON.stringify(bundle));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.bundle.members[0].name).toBe("Papa");
  });

  it("rejects tampered bundles (checksum)", () => {
    const bundle = exportFamilyStatus([member("a", "Papa")], { set: false });
    const tampered = { ...bundle, members: [member("a", "Chor")] };
    const parsed = parseFamilyStatus(JSON.stringify(tampered));
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) expect(parsed.error).toMatch(/Checksum/);
  });

  it("rejects wrong kind, future version and garbage", () => {
    expect(parseFamilyStatus("not json").ok).toBe(false);
    expect(parseFamilyStatus(JSON.stringify({ kind: "other", version: 1 })).ok).toBe(false);
    const bundle = exportFamilyStatus([], { set: false });
    expect(parseFamilyStatus(JSON.stringify({ ...bundle, version: 99 })).ok).toBe(false);
  });

  it("share link encode/decode round-trips, incl. Hindi names", () => {
    const bundle = exportFamilyStatus([member("a", "मम्मी")], { set: false });
    const link = encodeFamilyShareLink(bundle);
    expect(link).toContain("#family=");
    const decoded = decodeFamilyShareLink(link);
    expect(decoded.ok).toBe(true);
    if (decoded.ok) expect(decoded.bundle.members[0].name).toBe("मम्मी");
    expect(decodeFamilyShareLink("https://x.example/#family=!!!").ok).toBe(false);
  });

  it("merge adds new members, unions checks, dedupes, never deletes", () => {
    const local = [member("a", "Papa", [check("2026-12-20T10:00:00.000Z")])];
    const incoming = exportFamilyStatus(
      [
        member("a", "Papa", [check("2026-12-20T10:00:00.000Z"), check("2026-12-21T10:00:00.000Z", 10)]),
        member("b", "Mummy"),
      ],
      { set: true, setAt: "2026-12-05T00:00:00.000Z" },
    );
    const report = mergeFamilyStatus(local, { set: false }, incoming);
    expect(report.addedNames).toEqual(["Mummy"]);
    expect(report.updatedNames).toEqual(["Papa"]);
    expect(report.checksAdded).toBe(1);
    expect(report.members[0].checks).toHaveLength(2);
    expect(report.members[0].checks[0].at).toBe("2026-12-21T10:00:00.000Z"); // newest first
    expect(report.codeWord).toEqual({ set: true, setAt: "2026-12-05T00:00:00.000Z" });
  });

  it("merge matches by name when ids differ across phones", () => {
    const local = [member("phone1-id", "Papa")];
    const incoming = exportFamilyStatus(
      [member("phone2-id", "papa", [check("2026-12-21T10:00:00.000Z")])],
      { set: false },
    );
    const report = mergeFamilyStatus(local, { set: false }, incoming);
    expect(report.members).toHaveLength(1);
    expect(report.members[0].checks).toHaveLength(1);
  });

  it("merge respects the 5-member cap and reports skips", () => {
    const local = ["A", "B", "C", "D", "E"].map((n, i) => member(String(i), n));
    const incoming = exportFamilyStatus([member("z", "Extra")], { set: false });
    const report = mergeFamilyStatus(local, { set: false }, incoming);
    expect(report.members).toHaveLength(5);
    expect(report.skippedNames).toEqual(["Extra"]);
  });

  it("server sync is labelled roadmap, not live", () => {
    expect(FAMILY_SERVER_SYNC.status).toBe("roadmap");
  });
});

describe("43 iOS Safari content blocker rules", () => {
  it("normalizes domains and rejects junk", () => {
    expect(normalizeDomain("https://www.Example.com/path?x=1")).toBe("www.example.com");
    expect(normalizeDomain("*.tracker.io")).toBe("tracker.io");
    expect(normalizeDomain("not a domain")).toBeNull();
    expect(normalizeDomain("localhost")).toBeNull();
    expect(normalizeDomain("")).toBeNull();
  });

  it("generates anchored block rules, dedupes, reports skipped", () => {
    const { rules, skipped } = generateSafariContentBlockerRules([
      "sbi-kyc-update.xyz",
      "https://sbi-kyc-update.xyz/login",
      "bad domain!",
    ]);
    expect(rules).toHaveLength(1);
    expect(skipped).toEqual(["bad domain!"]);
    expect(rules[0].action.type).toBe("block");
    const filter = new RegExp(rules[0].trigger["url-filter"]);
    expect(filter.test("https://sbi-kyc-update.xyz/login")).toBe(true);
    expect(filter.test("https://login.sbi-kyc-update.xyz/")).toBe(true);
    expect(filter.test("https://evilsbi-kyc-update.xyz/")).toBe(false);
    expect(filter.test("https://sbi-kyc-update.xyz.evil.com/")).toBe(false);
  });

  it("supports block-cookies + third-party only, JSON parses", () => {
    const json = safariContentBlockerJson(["tracker.example.com"], {
      action: "block-cookies",
      thirdPartyOnly: true,
    });
    const rules = JSON.parse(json);
    expect(rules[0].action.type).toBe("block-cookies");
    expect(rules[0].trigger["load-type"]).toEqual(["third-party"]);
  });
});

describe("47 Pro license (offline Ed25519, checkout not live)", () => {
  const now = new Date("2027-01-15T10:00:00.000Z");
  const payload: LicensePayload = {
    v: 1,
    plan: "pro-yearly",
    sub: "order-hash-123",
    iat: Math.floor(new Date("2027-01-01T00:00:00Z").getTime() / 1000),
    exp: Math.floor(new Date("2028-01-01T00:00:00Z").getTime() / 1000),
    seats: 5,
  };

  it("checkout is honestly not live", () => {
    expect(PRO_CONFIG.checkoutLive).toBe(false);
    expect(PRO_CONFIG.checkoutUrl).toBeNull();
    expect(PRO_CONFIG.buttonLabel).toBe("Pro launching soon");
  });

  it("base32 round-trips", () => {
    const bytes = new TextEncoder().encode("SurakshaAI सुरक्षा 123");
    expect(new TextDecoder().decode(base32Decode(base32Encode(bytes)))).toBe("SurakshaAI सुरक्षा 123");
  });

  it("test-signed key verifies only with allowTestKeys", async () => {
    const key = await issueLicenseKey(payload, TEST_ONLY_LICENSE_KEYPAIR.privateKeyJwk);
    expect(key).toMatch(/^SURAKSHA-[A-Z2-7-]+\.[A-Z2-7-]+\.[A-Z2-7]{8}$/);
    const ok = await verifyLicenseKey(key, { allowTestKeys: true, now });
    expect(ok.status).toBe("valid");
    // Default = production key (none yet) -> honest not-configured, never a pass.
    const prod = await verifyLicenseKey(key, { now });
    expect(prod.status).toBe("not-configured");
  });

  it("tampered payload fails checksum/signature", async () => {
    const key = await issueLicenseKey(payload, TEST_ONLY_LICENSE_KEYPAIR.privateKeyJwk);
    const parsed = parseLicenseKey(key);
    expect(parsed.ok).toBe(true);
    // Re-sign nothing: swap in a richer payload with the old signature.
    if (parsed.ok) {
      const forged = formatLicenseKey({ ...payload, seats: 999 }, parsed.signature);
      const res = await verifyLicenseKey(forged, { allowTestKeys: true, now });
      expect(res.status).toBe("invalid");
    }
    // Single-character typo is caught by the checksum.
    const typo = key.replace(/SURAKSHA-(.)/, (_m, c: string) => `SURAKSHA-${c === "A" ? "B" : "A"}`);
    expect(parseLicenseKey(typo).ok).toBe(false);
    expect(parseLicenseKey("SURAKSHA-XXXX").ok).toBe(false);
  });

  it("expired key -> grace -> expired activation states", async () => {
    const expiredPayload = { ...payload, exp: Math.floor(new Date("2027-01-10T00:00:00Z").getTime() / 1000) };
    const key = await issueLicenseKey(expiredPayload, TEST_ONLY_LICENSE_KEYPAIR.privateKeyJwk);
    const grace = await activatePro(key, { allowTestKeys: true, now }); // 5 days after exp
    expect(grace.status).toBe("grace");
    const later = await activatePro(key, {
      allowTestKeys: true,
      now: new Date("2027-03-01T00:00:00Z"),
    });
    expect(later.status).toBe("expired");
    expect(later.buttonLabel).toBe("Pro launching soon");
  });

  it("active state reports plan/seats/days; no key = free", async () => {
    const key = await issueLicenseKey(payload, TEST_ONLY_LICENSE_KEYPAIR.privateKeyJwk);
    const state = await activatePro(key, { allowTestKeys: true, now });
    expect(state.status).toBe("active");
    expect(state.plan).toBe("pro-yearly");
    expect(state.seats).toBe(5);
    expect(state.daysLeft).toBeGreaterThan(300);
    expect(proActivationState(null).status).toBe("free");
  });
});

describe("48 dukaan mode", () => {
  const entries: DukaanEntry[] = [
    { id: "1", at: "2026-12-27T09:00:00.000Z", amountInr: 500, method: "upi", status: "verified-in-bank" },
    { id: "2", at: "2026-12-27T10:00:00.000Z", amountInr: 1200, method: "upi", status: "fake-confirmed", screenshotFlagged: true },
    { id: "3", at: "2026-12-27T11:00:00.000Z", amountInr: 300, method: "cash", status: "claimed-paid" },
    { id: "4", at: "2026-12-26T11:00:00.000Z", amountInr: 999, method: "upi", status: "verified-in-bank" },
  ];

  it("daily summary separates verified / claimed / fake", () => {
    const s = dukaanDailySummary(entries, "2026-12-27");
    expect(s.totalEntries).toBe(3);
    expect(s.verifiedTotalInr).toBe(500);
    expect(s.fakeTotalInr).toBe(1200);
    expect(s.fakeCount).toBe(1);
    expect(s.claimedTotalInr).toBe(300);
    expect(s.pendingCount).toBe(1);
    expect(s.byMethod.upi).toEqual({ count: 2, verifiedInr: 500 });
    expect(s.headline).toContain("fake");
    expect(dukaanDailySummary(entries, "2026-12-25").totalEntries).toBe(0);
  });

  it("add validates amount; status update is immutable", () => {
    expect(addDukaanEntry([], { amountInr: 0, method: "upi", status: "claimed-paid" }).error).toBeTruthy();
    expect(addDukaanEntry([], { amountInr: 5_000_000, method: "upi", status: "claimed-paid" }).error).toBeTruthy();
    const added = addDukaanEntry([], { amountInr: 250.555, method: "upi", status: "claimed-paid" });
    expect(added.entry?.amountInr).toBe(250.56);
    const updated = updateDukaanStatus(entries, "3", "verified-in-bank");
    expect(updated.find((e) => e.id === "3")?.status).toBe("verified-in-bank");
    expect(entries.find((e) => e.id === "3")?.status).toBe("claimed-paid");
  });

  it("CSV export escapes commas/quotes and sorts oldest first", () => {
    const csv = dukaanCsv([
      { id: "x", at: "2026-12-27T12:00:00.000Z", amountInr: 100, method: "upi", status: "fake-confirmed", customerLabel: 'bola "paid", bhaaga', note: "line1" },
      ...entries,
    ]);
    const lines = csv.trim().split("\n");
    expect(lines[0]).toBe("date_time,amount_inr,method,status,customer,screenshot_flagged,note");
    expect(lines[1]).toContain("2026-12-26");
    expect(csv).toContain('"bola ""paid"", bhaaga"');
  });
});

describe("49 school/society pack", () => {
  it("poster is printable Hinglish HTML with 1930 and escaped org name", () => {
    const html = generatePosterHtml({ orgName: "<script>alert(1)</script> Society", date: "Sunday", venue: "Club house" });
    expect(html).toContain("1930");
    expect(html).toContain("@page");
    expect(html).toContain("OTP / PIN / CVV");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("workshop outline + checklist data are complete", () => {
    expect(WORKSHOP_OUTLINE.length).toBeGreaterThanOrEqual(5);
    expect(WORKSHOP_OUTLINE.reduce((s, x) => s + x.minutes, 0)).toBeGreaterThanOrEqual(45);
    expect(GROUP_CHECKLIST.map((c) => c.id)).toContain("helpline");
    expect(new Set(GROUP_CHECKLIST.map((c) => c.id)).size).toBe(GROUP_CHECKLIST.length);
  });
});

describe("50 i18n", () => {
  it("hi and en have identical full key sets", () => {
    expect(missingI18nKeys("hi")).toEqual([]);
    expect(missingI18nKeys("en")).toEqual([]);
    expect(Object.keys(I18N_STRINGS.hi).length).toBeGreaterThanOrEqual(25);
  });

  it("bn/ta/te/mr have key strings and fall back to English", () => {
    for (const lang of ["bn", "ta", "te", "mr"] as const) {
      expect(I18N_STRINGS[lang].checkerTitle).toBeTruthy();
      expect(I18N_STRINGS[lang].call1930).toContain("1930");
      // disclaimer is intentionally not translated yet -> English fallback
      expect(t(lang, "disclaimer")).toBe(I18N_STRINGS.en.disclaimer);
      expect(missingI18nKeys(lang).length).toBeGreaterThan(0);
    }
  });

  it("resolveLanguage normalises locales, unknown -> en", () => {
    expect(resolveLanguage("hi-IN")).toBe("hi");
    expect(resolveLanguage("BN_bd")).toBe("bn");
    expect(resolveLanguage("fr-FR")).toBe("en");
    expect(resolveLanguage(null)).toBe("en");
  });

  it("t() falls back to key and interpolates vars", () => {
    expect(t("hi", "no-such-key")).toBe("no-such-key");
    expect(t("en", "riskScore")).toBe("Risk score");
    expect(t("xx", "checkLink")).toBe("Check link");
  });

  it("base64url helpers round-trip Unicode", () => {
    expect(base64UrlDecode(base64UrlEncode("सुरक्षा ✓"))).toBe("सुरक्षा ✓");
  });
});
