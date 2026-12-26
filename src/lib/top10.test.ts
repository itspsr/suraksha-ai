import { describe, expect, it } from "vitest";
import {
  addMember, alertText, codeWordMarker, familyScore, inviteText,
  memberStatus, recordFamilyCheck, MAX_FAMILY_MEMBERS, type FamilyMember,
} from "./family";
import { analyzeScreenshot, SCREENSHOT_CHECKLIST } from "./screenshot";
import {
  checkPasswordBreach, decryptVault, encryptVault, generatePassword,
  parseRangeResponse, sha1Hex, type VaultEntry,
} from "./vault";
import { isRemovablePath, parseAutorunInf, removablePathCandidates } from "./usb";
import { classifyWifi, wifiAdvice } from "./wifi";
import { complaintDraft } from "./emergency";
import { checkCallScript, checkScamText } from "./risk";
import { PERMISSION_GUIDES, SCAM_GUIDES } from "./guides";

/* ---------- Family Shield ---------- */
describe("Family Shield", () => {
  const now = new Date("2026-12-27T10:00:00Z");
  it("caps at 5 members and rejects duplicates/blank", () => {
    let members: FamilyMember[] = [];
    for (let i = 0; i < MAX_FAMILY_MEMBERS; i++)
      members = addMember(members, `Member ${i}`, undefined, now).members;
    expect(members).toHaveLength(5);
    expect(addMember(members, "Extra", undefined, now).error).toBeTruthy();
    expect(addMember(members.slice(0, 2), "member 0", undefined, now).error).toBeTruthy();
    expect(addMember([], "   ", undefined, now).error).toBeTruthy();
  });

  it("score is null with no members (no fake number)", () => {
    expect(familyScore([], { set: false }, now).score).toBeNull();
  });

  it("score computed from real checks + code-word marker", () => {
    let members = addMember([], "Mummy", "Maa", now).members;
    members = addMember(members, "Papa", undefined, now).members;
    // No checks, no code-word -> 0.
    expect(familyScore(members, { set: false }, now).score).toBe(0);
    members = recordFamilyCheck(members, members[0].id, {
      at: now.toISOString(), kind: "message-check", score: 10, verdict: "Safe",
    });
    const s = familyScore(members, codeWordMarker(now), now);
    // coverage 20 (1/2) + safety 36 (40*90/100) + code-word 10 + fresh 10 = 76
    expect(s.score).toBe(76);
    expect(s.parts).toHaveLength(4);
    expect(memberStatus(members[0], now)).toBe("safe");
    expect(memberStatus(members[1], now)).toBe("no-check");
  });

  it("code-word marker never contains the word", () => {
    const marker = codeWordMarker(now);
    expect(marker.set).toBe(true);
    expect(JSON.stringify(marker)).not.toContain("gupt-shabd");
    expect(Object.keys(marker).sort()).toEqual(["set", "setAt"]);
  });

  it("invite/alert text carry checker link and 1930", () => {
    expect(inviteText("Mummy")).toContain("https://itspsr.github.io/suraksha-ai/#checker");
    expect(alertText("Mummy", "Dangerous", 92)).toContain("1930");
  });
});

/* ---------- Screenshot metadata ---------- */
function jpegWithExifSoftware(software: string, width = 1080, height = 2400): Uint8Array {
  const value = new TextEncoder().encode(software + "\0");
  // TIFF (little-endian): header 8, IFD: count(2)+entry(12)+next(4), then value.
  const tiff = new Uint8Array(8 + 2 + 12 + 4 + value.length);
  const dv = new DataView(tiff.buffer);
  tiff.set([0x49, 0x49], 0); // II
  dv.setUint16(2, 42, true);
  dv.setUint32(4, 8, true); // IFD offset
  dv.setUint16(8, 1, true); // entry count
  dv.setUint16(10, 0x0131, true); // Software tag
  dv.setUint16(12, 2, true); // ASCII
  dv.setUint32(14, value.length, true);
  dv.setUint32(18, 26, true); // value offset
  tiff.set(value, 26);
  const exif = new Uint8Array(6 + tiff.length);
  exif.set(new TextEncoder().encode("Exif\0\0"), 0);
  exif.set(tiff, 6);
  const app1Len = exif.length + 2;
  const sof = new Uint8Array([0xff, 0xc0, 0x00, 0x11, 0x08,
    (height >> 8) & 0xff, height & 0xff, (width >> 8) & 0xff, width & 0xff,
    0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
  const out = new Uint8Array(2 + 4 + exif.length + sof.length + 2 + 20000);
  out.set([0xff, 0xd8, 0xff, 0xe1, (app1Len >> 8) & 0xff, app1Len & 0xff], 0);
  out.set(exif, 6);
  out.set(sof, 6 + exif.length);
  out[out.length - 2] = 0xff; out[out.length - 1] = 0xd9;
  return out;
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.length, false);
  out.set(new TextEncoder().encode(type), 4);
  out.set(data, 8);
  return out; // CRC zero — parser does not verify
}

function makePng(width: number, height: number, text?: [string, string]): Uint8Array {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, width, false); dv.setUint32(4, height, false);
  ihdr[8] = 8; ihdr[9] = 2;
  const parts = [new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", ihdr)];
  if (text) parts.push(pngChunk("tEXt", new TextEncoder().encode(`${text[0]}\0${text[1]}`)));
  parts.push(pngChunk("IDAT", new Uint8Array(20000))); // realistic size
  parts.push(pngChunk("IEND", new Uint8Array(0)));
  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

describe("Screenshot metadata parser", () => {
  it("JPEG EXIF Software=Photoshop is flagged with dimensions", () => {
    const r = analyzeScreenshot(jpegWithExifSoftware("Adobe Photoshop 25.0"));
    expect(r.format).toBe("jpeg");
    expect(r.width).toBe(1080); expect(r.height).toBe(2400);
    expect(r.hasExif).toBe(true);
    expect(r.software).toContain("photoshop");
    expect(r.verdict).toBe("Dangerous");
    expect(r.textEntries.some((e) => e.key === "EXIF Software")).toBe(true);
  });

  it("PNG Software text chunk is flagged", () => {
    const r = analyzeScreenshot(makePng(1080, 2400, ["Software", "GIMP 2.10"]));
    expect(r.format).toBe("png");
    expect(r.software).toContain("gimp");
    expect(r.flags.some((f) => f.kind === "png_software_chunk")).toBe(true);
    expect(r.score).toBeGreaterThanOrEqual(60);
  });

  it("clean portrait PNG has no edit flags but limits still stated", () => {
    const r = analyzeScreenshot(makePng(1080, 2400));
    expect(r.verdict).toBe("Safe");
    expect(r.limits).toContain("OCR nahi hai");
    expect(SCREENSHOT_CHECKLIST.length).toBeGreaterThanOrEqual(5);
  });

  it("unknown/tiny files are suspicious, score never 100", () => {
    const r = analyzeScreenshot(new Uint8Array([1, 2, 3, 4]));
    expect(r.format).toBe("unknown");
    expect(r.score).toBeLessThan(100);
    const tiny = analyzeScreenshot(makePng(200, 200));
    expect(tiny.flags.some((f) => f.kind === "tiny_dimensions")).toBe(true);
  });
});

/* ---------- Vault ---------- */
describe("Password vault crypto", () => {
  const entries: VaultEntry[] = [{
    id: "1", site: "bank.example", username: "pratik",
    password: "s3cret-entry-password", updatedAt: "2026-12-27T00:00:00Z",
  }];
  it("AES-GCM + PBKDF2 roundtrip; blob holds no plaintext", async () => {
    const blob = await encryptVault("mera-master-password", entries, 100_000);
    expect(blob.iterations).toBe(100_000);
    const serialised = JSON.stringify(blob);
    expect(serialised).not.toContain("s3cret-entry-password");
    expect(serialised).not.toContain("mera-master-password");
    expect(serialised).not.toContain("bank.example");
    await expect(decryptVault(blob, "mera-master-password")).resolves.toEqual(entries);
  });
  it("wrong master password fails honestly", async () => {
    const blob = await encryptVault("mera-master-password", entries, 100_000);
    await expect(decryptVault(blob, "galat-password-hai")).rejects.toThrow(/galat/);
  });
  it("short master password rejected", async () => {
    await expect(encryptVault("chhota", entries, 100_000)).rejects.toThrow(/10 characters/);
  });
  it("generator honours length and character classes", () => {
    for (let i = 0; i < 25; i++) {
      const pw = generatePassword({ length: 20 });
      expect(pw).toHaveLength(20);
      expect(pw).toMatch(/[a-z]/); expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[0-9]/); expect(pw).toMatch(/[^A-Za-z0-9]/);
    }
    expect(generatePassword({ length: 12, symbols: false })).not.toMatch(/[^A-Za-z0-9]/);
    expect(generatePassword()).not.toBe(generatePassword());
  });
});

describe("HIBP k-anonymity", () => {
  it("parseRangeResponse finds suffix count, else 0", () => {
    const body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\nABCDEF0123456789ABCDEF0123456789ABC:42\n";
    expect(parseRangeResponse(body, "ABCDEF0123456789ABCDEF0123456789ABC")).toBe(42);
    expect(parseRangeResponse(body, "FFFFF")).toBe(0);
  });
  it("only the 5-char prefix is sent; found/not-found/error honest", async () => {
    const hash = await sha1Hex("password123");
    const seen: string[] = [];
    const fetchFound = (async (url: string) => {
      seen.push(String(url));
      return { ok: true, status: 200, text: async () => `${hash.slice(5)}:12345` };
    }) as unknown as typeof fetch;
    await expect(checkPasswordBreach("password123", fetchFound))
      .resolves.toEqual({ status: "found", count: 12345 });
    expect(seen[0]).toBe(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`);
    expect(seen[0]).not.toContain(hash.slice(5));
    expect(seen[0]).not.toContain("password123");

    const fetchEmpty = (async () => ({ ok: true, status: 200, text: async () => "AAAA:1" })) as unknown as typeof fetch;
    await expect(checkPasswordBreach("password123", fetchEmpty))
      .resolves.toEqual({ status: "not-found", count: 0 });

    const fetchDown = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    const err = await checkPasswordBreach("password123", fetchDown);
    expect(err.status).toBe("error");
  });
});

/* ---------- USB autorun ---------- */
describe("USB autorun parser (TS mirror)", () => {
  it("worm autorun is Dangerous", () => {
    const r = parseAutorunInf("[autorun]\nopen=virus.exe\nicon=folder.ico\nlabel=Drive\n");
    expect(r.verdict).toBe("Dangerous");
    expect(r.executableTargets).toContain("virus.exe");
  });
  it("shellexecute + shell command flagged; benign is Suspicious", () => {
    expect(parseAutorunInf("[AutoRun]\r\nshellexecute=setup.scr\r\n").verdict).toBe("Dangerous");
    const benign = parseAutorunInf("[autorun]\nlabel=Photos\nicon=photos.ico\n");
    expect(benign.verdict).toBe("Suspicious");
    expect(parseAutorunInf("[other]\nopen=virus.exe\n").score).toBe(0);
  });
  it("removable paths per OS", () => {
    expect(isRemovablePath("E:\\", "windows")).toBe(true);
    expect(isRemovablePath("C:\\Users", "windows")).toBe(false);
    expect(isRemovablePath("/media/pratik/USB", "linux")).toBe(true);
    expect(isRemovablePath("/Volumes/USB", "macos")).toBe(true);
    expect(removablePathCandidates("linux", "pratik")[0]).toBe("/media/pratik");
  });
});

/* ---------- Wi-Fi guard ---------- */
describe("Wi-Fi classification", () => {
  it("classifies open/WEP/WPA/WPA2/WPA3/transition", () => {
    expect(classifyWifi("Open", "None")).toBe("open");
    expect(classifyWifi("Open", "WEP")).toBe("wep"); // WEP reports auth Open
    expect(classifyWifi("WPA-Personal", "TKIP")).toBe("wpa");
    expect(classifyWifi("WPA2-Personal", "CCMP")).toBe("wpa2");
    expect(classifyWifi("WPA3-Personal", "CCMP")).toBe("wpa3");
    expect(classifyWifi("WPA2 WPA3", "")).toBe("wpa2-wpa3");
    expect(classifyWifi("--", "")).toBe("open");
  });
  it("advice levels are honest", () => {
    expect(wifiAdvice("open").level).toBe("danger");
    expect(wifiAdvice("wep").level).toBe("danger");
    expect(wifiAdvice("wpa2").level).toBe("ok");
    expect(wifiAdvice("unknown").hinglish).toContain("safe' mat samjho");
  });
});

/* ---------- Emergency complaint draft ---------- */
describe("Complaint draft generator", () => {
  const fields = {
    name: "Pratik Kumar", phone: "98XXXXXXXX", fraudType: "Digital arrest call",
    amount: "50000", dateTime: "27 Dec 2026, 11:30 AM", bank: "SBI",
    utr: "UTR123456", fraudsterDetail: "+91-9000000000",
    description: "CBI officer bankar video call par paise mangwaye.",
  };
  it("hinglish draft includes all supplied facts", () => {
    const { text, missing } = complaintDraft({ ...fields, language: "hinglish" });
    expect(missing).toEqual([]);
    for (const s of ["Pratik Kumar", "₹50000", "SBI", "UTR123456", "+91-9000000000", "1930"])
      expect(text).toContain(s);
  });
  it("english draft + missing fields reported, not invented", () => {
    const { text, missing } = complaintDraft({
      name: "", fraudType: "", language: "english",
    });
    expect(missing.length).toBeGreaterThanOrEqual(3);
    expect(text).toContain("(your name)");
  });
});

/* ---------- Call scam shield + guides ---------- */
describe("Call scam shield patterns", () => {
  it("digital arrest script is Dangerous", () => {
    const r = checkCallScript(
      "Main CBI officer bol raha hoon, aap digital arrest me hain, video call par raho, call mat kaato, kisi ko mat batao, safe account me paise transfer karo",
    );
    expect(r.verdict).toBe("Dangerous");
    expect(r.signals.some((s) => s.kind === "call_stay_on_line")).toBe(true);
  });
  it("TRAI/SIM and bank-officer patterns fire", () => {
    expect(checkScamText("TRAI se call hai, aapka SIM 2 ghante me band ho jayega, officer se baat karne ke liye 9 dabao")
      .signals.some((s) => s.kind === "trai_sim_threat")).toBe(true);
    expect(checkScamText("Main bank officer bol raha hoon, KYC update ke liye OTP batao warna account band ho jayega")
      .signals.some((s) => s.kind === "bank_officer_call")).toBe(true);
  });
  it("guides cover digital arrest, courier, TRAI, bank; permission OS list complete", () => {
    const ids = SCAM_GUIDES.map((g) => g.id);
    for (const id of ["digital-arrest", "courier-customs", "trai-sim", "bank-officer"])
      expect(ids).toContain(id);
    for (const g of SCAM_GUIDES) {
      expect(g.abhiKyaKaro.length).toBeGreaterThan(0);
      expect(g.kyaMatKaro.length).toBeGreaterThan(0);
    }
    expect(PERMISSION_GUIDES.map((p) => p.os)).toEqual(
      expect.arrayContaining(["windows", "macos", "linux", "android", "ios"]));
  });
});
