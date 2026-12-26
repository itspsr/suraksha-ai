/**
 * Fake payment-screenshot detector — on-device metadata heuristics only.
 *
 * Parses JPEG segments (APP1 EXIF/XMP, COM, SOF dimensions) and PNG chunks
 * (IHDR, tEXt/iTXt/zTXt, eXIf, tIME) from raw bytes. There is NO OCR and
 * NO AI model: we cannot read the amount/UTR from pixels, and a clean
 * metadata result does NOT prove a screenshot is genuine (metadata can be
 * stripped). The UI pairs this with a manual verify checklist.
 */

export interface ScreenshotFlag {
  kind: string;
  severity: number; // 0..100 contribution weight
  evidence: string;
}

export interface ScreenshotReport {
  format: "jpeg" | "png" | "unknown";
  width?: number;
  height?: number;
  sizeBytes: number;
  /** Editing/AI software names found in metadata, if any. */
  software: string[];
  /** PNG text chunks / JPEG comment+XMP snippets (truncated). */
  textEntries: { key: string; value: string }[];
  hasExif: boolean;
  flags: ScreenshotFlag[];
  /** Heuristic suspicion 0..95 — never 100, metadata is not proof. */
  score: number;
  verdict: "Safe" | "Suspicious" | "Dangerous";
  limits: string;
}

export const SCREENSHOT_LIMITS =
  "Ye sirf file ke metadata (chhupi jaankari) ki jaanch hai — photo ke andar likha amount/UTR ye nahi padh sakta (OCR nahi hai). " +
  "Metadata saaf hone ka matlab screenshot pakka asli hai, ye bilkul nahi — metadata hataya bhi ja sakta hai. " +
  "Asli tasdeek hamesha apne bank/UPI app ki history se karo.";

const EDITING_TOOLS = [
  "photoshop", "gimp", "canva", "picsart", "snapseed", "lightroom",
  "pixlr", "photopea", "fotor", "faceapp", "inshot", "capcut",
  "stable diffusion", "midjourney", "dall-e", "ai generated",
];

const latin1 = (bytes: Uint8Array, start = 0, end = bytes.length) => {
  let s = "";
  for (let i = start; i < end; i++) s += String.fromCharCode(bytes[i]);
  return s;
};

function findTools(haystack: string, into: Set<string>) {
  const h = haystack.toLowerCase();
  for (const tool of EDITING_TOOLS) if (h.includes(tool)) into.add(tool);
}

/* ---------------- JPEG ---------------- */

function parseExifSoftware(seg: Uint8Array, textEntries: { key: string; value: string }[]) {
  // seg starts after "Exif\0\0"; TIFF header follows.
  if (seg.length < 8) return;
  const le = seg[0] === 0x49 && seg[1] === 0x49; // "II"
  const be = seg[0] === 0x4d && seg[1] === 0x4d; // "MM"
  if (!le && !be) return;
  const u16 = (o: number) => (le ? seg[o] | (seg[o + 1] << 8) : (seg[o] << 8) | seg[o + 1]);
  const u32 = (o: number) =>
    le
      ? (seg[o] | (seg[o + 1] << 8) | (seg[o + 2] << 16) | (seg[o + 3] << 24)) >>> 0
      : ((seg[o] << 24) | (seg[o + 1] << 16) | (seg[o + 2] << 8) | seg[o + 3]) >>> 0;
  if (u16(2) !== 42) return;
  const ifd = u32(4);
  if (ifd + 2 > seg.length) return;
  const count = u16(ifd);
  const TAGS: Record<number, string> = {
    0x010f: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime",
  };
  for (let i = 0; i < count; i++) {
    const entry = ifd + 2 + i * 12;
    if (entry + 12 > seg.length) break;
    const tag = u16(entry);
    const name = TAGS[tag];
    if (!name) continue;
    const type = u16(entry + 2);
    const n = u32(entry + 4);
    if (type !== 2 || n === 0 || n > 4096) continue; // ASCII only
    const valueOffset = n <= 4 ? entry + 8 : u32(entry + 8);
    if (valueOffset + n > seg.length) continue;
    const value = latin1(seg, valueOffset, valueOffset + n).replace(/\0+$/, "").trim();
    if (value) textEntries.push({ key: `EXIF ${name}`, value: value.slice(0, 120) });
  }
}

function parseJpeg(bytes: Uint8Array, report: ScreenshotReport, tools: Set<string>) {
  let offset = 2; // skip SOI
  while (offset + 4 <= bytes.length) {
    if (bytes[offset] !== 0xff) break;
    const marker = bytes[offset + 1];
    if (marker === 0xd9 || marker === 0xda) break; // EOI / SOS (image data)
    const length = (bytes[offset + 2] << 8) | bytes[offset + 3];
    if (length < 2 || offset + 2 + length > bytes.length + 2) break;
    const segStart = offset + 4;
    const segEnd = Math.min(bytes.length, offset + 2 + length);
    const seg = bytes.subarray(segStart, segEnd);

    if (marker === 0xe1) {
      // APP1: EXIF or XMP
      const head = latin1(seg, 0, Math.min(29, seg.length));
      if (head.startsWith("Exif\0\0")) {
        report.hasExif = true;
        parseExifSoftware(seg.subarray(6), report.textEntries);
      } else if (head.includes("xmp") || head.includes("XMP")) {
        const xmp = latin1(seg);
        const creator = xmp.match(/CreatorTool[">\s]*([^<"]{2,80})/);
        if (creator) report.textEntries.push({ key: "XMP CreatorTool", value: creator[1].trim().slice(0, 120) });
        findTools(xmp, tools);
      }
    } else if (marker === 0xfe) {
      // COM comment
      const comment = latin1(seg).trim();
      if (comment) report.textEntries.push({ key: "JPEG comment", value: comment.slice(0, 120) });
      findTools(comment, tools);
    } else if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      // SOF: precision(1) height(2) width(2)
      if (seg.length >= 5) {
        report.height = (seg[1] << 8) | seg[2];
        report.width = (seg[3] << 8) | seg[4];
      }
    }
    offset += 2 + length;
  }
  for (const e of report.textEntries) findTools(e.value, tools);
}

/* ---------------- PNG ---------------- */

function parsePng(bytes: Uint8Array, report: ScreenshotReport, tools: Set<string>) {
  let offset = 8; // signature
  const u32be = (o: number) =>
    ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
  while (offset + 12 <= bytes.length) {
    const length = u32be(offset);
    const type = latin1(bytes, offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = Math.min(bytes.length, dataStart + length);
    const data = bytes.subarray(dataStart, dataEnd);
    if (type === "IHDR" && data.length >= 8) {
      report.width = u32be(dataStart);
      report.height = u32be(dataStart + 4);
    } else if (type === "tEXt" || type === "iTXt") {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const key = latin1(data, 0, nul);
        // iTXt has extra fields after keyword; value scan is best-effort.
        const value = latin1(data, nul + 1).replace(/[^\x20-\x7e]/g, " ").trim();
        report.textEntries.push({ key, value: value.slice(0, 120) });
        findTools(`${key} ${value}`, tools);
      }
    } else if (type === "zTXt") {
      const nul = data.indexOf(0);
      if (nul > 0) {
        const key = latin1(data, 0, nul);
        report.textEntries.push({ key, value: "(compressed text — browser me khola nahi gaya)" });
        findTools(key, tools);
      }
    } else if (type === "eXIf") {
      report.hasExif = true;
    } else if (type === "tIME" && data.length >= 7) {
      const year = (data[0] << 8) | data[1];
      report.textEntries.push({
        key: "PNG tIME",
        value: `${year}-${String(data[2]).padStart(2, "0")}-${String(data[3]).padStart(2, "0")}`,
      });
    }
    if (type === "IEND") break;
    offset = dataEnd + 4; // skip CRC
  }
}

/* ---------------- main ---------------- */

export function analyzeScreenshot(bytes: Uint8Array): ScreenshotReport {
  const report: ScreenshotReport = {
    format: "unknown",
    sizeBytes: bytes.length,
    software: [],
    textEntries: [],
    hasExif: false,
    flags: [],
    score: 0,
    verdict: "Safe",
    limits: SCREENSHOT_LIMITS,
  };
  const tools = new Set<string>();
  const add = (kind: string, severity: number, evidence: string) =>
    report.flags.push({ kind, severity, evidence });

  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    report.format = "jpeg";
    parseJpeg(bytes, report, tools);
    if (!report.hasExif)
      add("no_exif", 20, "Photo me camera EXIF nahi hai — screenshot/forward/edit ki gayi photo me aksar gayab hota hai (kamzor ishara, akela saboot nahi).");
    if (!(bytes[bytes.length - 2] === 0xff && bytes[bytes.length - 1] === 0xd9))
      add("truncated_jpeg", 30, "JPEG ka end marker nahi mila — file kati hui ya badli hui ho sakti hai.");
  } else if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47
  ) {
    report.format = "png";
    parsePng(bytes, report, tools);
    const softwareChunk = report.textEntries.find((e) => /software|creator|tool/i.test(e.key));
    if (softwareChunk)
      add("png_software_chunk", 45, `PNG me '${softwareChunk.key}' jaankari hai (${softwareChunk.value}) — ye kisi tool se bani/edit hui file hai. Asli phone screenshot me ye aam taur par nahi hota.`);
  } else {
    add("unknown_format", 40, "File JPEG/PNG screenshot jaisi nahi lagti — payment screenshot aam taur par PNG/JPEG hota hai. Bhejne wale se asli screenshot maango.");
  }

  report.software = [...tools];
  for (const tool of report.software)
    add("editing_software", 65, `Metadata me editing tool ka naam mila: '${tool}'. Payment screenshot ko edit karne ki koi wajah nahi hoti — bahut bada shak.`);

  if (report.width && report.height) {
    const ratio = report.width / report.height;
    if (ratio > 1.4)
      add("landscape", 25, `Photo chaudi (landscape ${report.width}×${report.height}) hai — phone payment screenshot aam taur par lamba (portrait) hota hai.`);
    if (report.width < 300 || report.height < 300)
      add("tiny_dimensions", 25, `Photo bahut chhoti hai (${report.width}×${report.height}) — asli screenshot isse bada hota hai; chhoti photo me edit chhupana aasan hota hai.`);
  }
  if (bytes.length > 0 && bytes.length < 15_000 && report.format !== "unknown")
    add("tiny_file", 20, `File sirf ${Math.round(bytes.length / 1024)} KB hai — asli payment screenshot aam taur par isse bada hota hai (dobara save/compress ki gayi ho sakti hai).`);

  // Independent-evidence combination, capped at 95 (never proof).
  let survival = 1;
  for (const f of report.flags) survival *= 1 - f.severity / 100;
  report.score = Math.min(95, Math.round(100 * (1 - survival)));
  report.verdict = report.score >= 60 ? "Dangerous" : report.score >= 30 ? "Suspicious" : "Safe";
  if (report.flags.length === 0)
    add("no_metadata_flags", 0, "Metadata me koi edit ka ishara nahi mila — lekin iska matlab ye nahi ki screenshot pakka asli hai. Neeche wali checklist se bank app me tasdeek karo.");
  return report;
}

/** Manual verify checklist — ticking "problem mili" raises suspicion in UI. */
export const SCREENSHOT_CHECKLIST: { id: string; label: string }[] = [
  { id: "utr", label: "UTR/transaction ID apne bank/UPI app ki history me nahi mila ya match nahi hua" },
  { id: "amount-time", label: "Amount ya samay (time/date) mere account ke record se match nahi karta" },
  { id: "sender", label: "Bhejne wale ka naam/UPI ID pehchana nahi ja raha ya ajeeb lag raha hai" },
  { id: "ui-cues", label: "Font, alignment, rang ya logo asli app se alag/ajeeb lag raha hai (kat-phat, dhundla hissa)" },
  { id: "pressure", label: "Bhejne wala jaldi karne / screenshot par hi bharosa karne ka pressure daal raha hai" },
];
