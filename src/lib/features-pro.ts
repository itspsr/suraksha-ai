/**
 * SurakshaAI v0.4.0 — Features 41–50 (Family / Pro / Platform).
 *
 * Honest scope, per feature:
 *  41 Family sync — MANUAL export/import (JSON file or share link) with a
 *     versioned format + checksum + merge. There is still NO server sync;
 *     that stays a labelled Pro roadmap item (see FAMILY_SERVER_SYNC).
 *  43 iOS content-blocker rule generator (Safari format). The rules only
 *     take effect inside a future iOS app shipping a Content Blocker
 *     extension — generating them here blocks nothing by itself.
 *  47 Pro license — offline Ed25519-signed key format + verification.
 *     Checkout is NOT live (PRO_CONFIG.checkoutLive === false) and no
 *     production signing key exists yet, so no real key can activate Pro
 *     today. The embedded keypair is TEST ONLY and is rejected unless a
 *     caller explicitly passes allowTestKeys (tests/dev only).
 *  48 Dukaan mode — a local fake-payment log for shopkeepers. It records
 *     what the shopkeeper observed; it cannot verify a payment with a bank.
 *  49 School/society pack — printable poster HTML + workshop data.
 *  50 i18n — hi/en full checker strings; bn/ta/te/mr key strings with
 *     English fallback. website/i18n.js is a plain-JS port of the same
 *     dictionary (generated from I18N_STRINGS below — keep them in sync).
 *
 * Core safety features are never locked behind Pro. Nothing in this file
 * makes a network request.
 */
import type { CodeWordMarker, FamilyMember } from "./family";
import { CHECKER_LINK, MAX_FAMILY_MEMBERS } from "./family";

/* ------------------------------------------------------------------ */
/* Small shared helpers                                                */
/* ------------------------------------------------------------------ */

/** cyrb53 — fast non-cryptographic hash. For corruption checks ONLY,
 *  never for security (license security comes from the Ed25519 signature). */
export function checksum53(input: string, seed = 0): string {
  let h1 = 0xdeadbeef ^ seed;
  let h2 = 0x41c6ce57 ^ seed;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, "0") + (h1 >>> 0).toString(16).padStart(8, "0");
}

export function base64UrlEncode(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(encoded: string): string {
  const b64 = encoded.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/* ------------------------------------------------------------------ */
/* 41 — Family sync: manual export / import / share link / merge       */
/* ------------------------------------------------------------------ */

export const FAMILY_SERVER_SYNC = {
  status: "roadmap" as const,
  label: "Server sync (Pro roadmap) — abhi manual export/import hi hai, koi server nahi",
  labelEn: "Server sync is a Pro roadmap item — today sync is manual export/import only, no server",
};

export const FAMILY_EXPORT_KIND = "suraksha-family-status";
export const FAMILY_EXPORT_VERSION = 1;
const MAX_CHECKS_PER_MEMBER = 50;

export interface FamilyStatusBundle {
  kind: typeof FAMILY_EXPORT_KIND;
  version: typeof FAMILY_EXPORT_VERSION;
  exportedAt: string; // ISO
  deviceLabel?: string; // e.g. "Papa ka phone" — user-chosen, optional
  members: FamilyMember[];
  codeWord: CodeWordMarker; // marker only, never the word itself
  sync: { mode: "manual-file-or-link"; serverSync: "roadmap" };
  checksum: string; // checksum53 over the canonical payload (see below)
}

function familyPayloadForChecksum(b: Omit<FamilyStatusBundle, "checksum">): string {
  // Fixed key order so export and import hash the identical string.
  return JSON.stringify({
    kind: b.kind,
    version: b.version,
    exportedAt: b.exportedAt,
    deviceLabel: b.deviceLabel ?? null,
    members: b.members,
    codeWord: b.codeWord,
    sync: b.sync,
  });
}

export function exportFamilyStatus(
  members: FamilyMember[],
  codeWord: CodeWordMarker,
  opts: { deviceLabel?: string; now?: Date } = {},
): FamilyStatusBundle {
  const base: Omit<FamilyStatusBundle, "checksum"> = {
    kind: FAMILY_EXPORT_KIND,
    version: FAMILY_EXPORT_VERSION,
    exportedAt: (opts.now ?? new Date()).toISOString(),
    deviceLabel: opts.deviceLabel?.trim() || undefined,
    // Deep copy so later local edits can't mutate an exported bundle.
    members: JSON.parse(JSON.stringify(members)) as FamilyMember[],
    codeWord: { ...codeWord },
    sync: { mode: "manual-file-or-link", serverSync: "roadmap" },
  };
  return { ...base, checksum: checksum53(familyPayloadForChecksum(base)) };
}

export type FamilyImportResult =
  | { ok: true; bundle: FamilyStatusBundle }
  | { ok: false; error: string };

function isValidMember(m: unknown): m is FamilyMember {
  if (!m || typeof m !== "object") return false;
  const o = m as Record<string, unknown>;
  return (
    typeof o.id === "string" &&
    typeof o.name === "string" &&
    o.name.trim().length > 0 &&
    typeof o.addedAt === "string" &&
    Array.isArray(o.checks) &&
    o.checks.every(
      (c) =>
        c &&
        typeof c === "object" &&
        typeof (c as Record<string, unknown>).at === "string" &&
        typeof (c as Record<string, unknown>).kind === "string" &&
        typeof (c as Record<string, unknown>).score === "number" &&
        ["Safe", "Suspicious", "Dangerous"].includes(
          String((c as Record<string, unknown>).verdict),
        ),
    )
  );
}

/** Parse + validate an exported bundle (object or JSON string).
 *  Rejects wrong kind, unsupported version, bad shape, checksum mismatch. */
export function parseFamilyStatus(input: string | unknown): FamilyImportResult {
  let raw: unknown = input;
  if (typeof input === "string") {
    try {
      raw = JSON.parse(input);
    } catch {
      return { ok: false, error: "Ye file/link sahi JSON nahi hai — export dobara bhejo." };
    }
  }
  if (!raw || typeof raw !== "object") return { ok: false, error: "Family data khaali hai." };
  const b = raw as Record<string, unknown>;
  if (b.kind !== FAMILY_EXPORT_KIND)
    return { ok: false, error: "Ye SurakshaAI family export nahi lagta." };
  if (b.version !== FAMILY_EXPORT_VERSION)
    return {
      ok: false,
      error: `Family export version ${String(b.version)} support nahi hai (ye app version ${FAMILY_EXPORT_VERSION} padhta hai). App update karo.`,
    };
  if (!Array.isArray(b.members) || !b.members.every(isValidMember))
    return { ok: false, error: "Family members ka data kharab hai — import roka gaya." };
  if (b.members.length > MAX_FAMILY_MEMBERS)
    return { ok: false, error: `Export me ${MAX_FAMILY_MEMBERS} se zyada members hain — import roka gaya.` };
  const cw = b.codeWord as Record<string, unknown> | undefined;
  if (!cw || typeof cw.set !== "boolean")
    return { ok: false, error: "Code-word marker kharab hai — import roka gaya." };
  if (typeof b.exportedAt !== "string" || typeof b.checksum !== "string")
    return { ok: false, error: "Export adhoora hai (date/checksum missing)." };

  const bundle = raw as unknown as FamilyStatusBundle;
  const expected = checksum53(familyPayloadForChecksum(bundle));
  if (expected !== bundle.checksum)
    return {
      ok: false,
      error: "Checksum match nahi hua — file/link raste me badal ya toot gaya hai. Dobara export bhejo.",
    };
  return { ok: true, bundle };
}

export interface FamilyMergeReport {
  members: FamilyMember[];
  codeWord: CodeWordMarker;
  addedNames: string[];
  updatedNames: string[];
  checksAdded: number;
  skippedNames: string[]; // would exceed MAX_FAMILY_MEMBERS
}

/**
 * Merge an imported bundle into local members.
 * Match by id first, then by case-insensitive name (same person added
 * separately on two phones). Checks are unioned + deduped, newest first,
 * capped. Nothing local is ever deleted by a merge.
 */
export function mergeFamilyStatus(
  localMembers: FamilyMember[],
  localCodeWord: CodeWordMarker,
  incoming: FamilyStatusBundle,
): FamilyMergeReport {
  const members: FamilyMember[] = JSON.parse(JSON.stringify(localMembers));
  const addedNames: string[] = [];
  const updatedNames: string[] = [];
  const skippedNames: string[] = [];
  let checksAdded = 0;

  for (const inc of incoming.members) {
    const idx = members.findIndex(
      (m) => m.id === inc.id || m.name.toLowerCase() === inc.name.toLowerCase(),
    );
    if (idx === -1) {
      if (members.length >= MAX_FAMILY_MEMBERS) {
        skippedNames.push(inc.name);
        continue;
      }
      members.push(JSON.parse(JSON.stringify(inc)) as FamilyMember);
      addedNames.push(inc.name);
      checksAdded += inc.checks.length;
      continue;
    }
    const local = members[idx];
    const seen = new Set(local.checks.map((c) => `${c.at}|${c.kind}|${c.score}|${c.verdict}`));
    const fresh = inc.checks.filter(
      (c) => !seen.has(`${c.at}|${c.kind}|${c.score}|${c.verdict}`),
    );
    if (fresh.length > 0 || (!local.relation && inc.relation)) {
      local.checks = [...local.checks, ...fresh]
        .sort((a, b) => b.at.localeCompare(a.at))
        .slice(0, MAX_CHECKS_PER_MEMBER);
      local.relation = local.relation ?? inc.relation;
      if (inc.addedAt < local.addedAt) local.addedAt = inc.addedAt;
      checksAdded += fresh.length;
      updatedNames.push(local.name);
    }
  }

  // Code-word marker: set if either side set it; keep the latest setAt.
  const codeWord: CodeWordMarker =
    localCodeWord.set || incoming.codeWord.set
      ? {
          set: true,
          setAt: [localCodeWord.setAt, incoming.codeWord.setAt]
            .filter(Boolean)
            .sort()
            .at(-1),
        }
      : { set: false };

  return { members, codeWord, addedNames, updatedNames, checksAdded, skippedNames };
}

/** Share link: bundle in the URL fragment (#family=...). Fragments are not
 *  sent to servers by browsers, but anyone holding the link can read the
 *  names + check history inside it — share only with family. */
export function encodeFamilyShareLink(
  bundle: FamilyStatusBundle,
  baseUrl: string = CHECKER_LINK,
): string {
  const base = baseUrl.split("#")[0];
  return `${base}#family=${base64UrlEncode(JSON.stringify(bundle))}`;
}

export function decodeFamilyShareLink(linkOrFragment: string): FamilyImportResult {
  const match = linkOrFragment.match(/family=([A-Za-z0-9_-]+)/);
  const encoded = match ? match[1] : linkOrFragment.trim();
  let json: string;
  try {
    json = base64UrlDecode(encoded);
  } catch {
    return { ok: false, error: "Share link toota hua hai — pura link copy karke dobara bhejo." };
  }
  return parseFamilyStatus(json);
}

export const FAMILY_SHARE_PRIVACY_NOTE =
  "Is link/file me family ke naam aur check history hai. Sirf apne parivaar ko bhejo, public group me mat daalo. Server par kuch nahi jata — sync manual hai (server sync Pro roadmap hai).";

/* ------------------------------------------------------------------ */
/* 43 — iOS Safari Content Blocker rule generator                      */
/* ------------------------------------------------------------------ */

export interface SafariContentBlockerRule {
  trigger: {
    "url-filter": string;
    "url-filter-is-case-sensitive"?: boolean;
    "load-type"?: Array<"first-party" | "third-party">;
    "resource-type"?: string[];
    "if-domain"?: string[];
    "unless-domain"?: string[];
  };
  action: { type: "block" | "block-cookies" | "css-display-none"; selector?: string };
}

const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Normalise user/list input to a bare registrable-looking domain, or null. */
export function normalizeDomain(input: string): string | null {
  let d = input.trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""); // strip scheme
  d = d.split(/[/?#]/)[0]; // strip path/query
  d = d.split("@").at(-1) ?? d; // strip userinfo trick
  d = d.split(":")[0]; // strip port
  d = d.replace(/^\*\./, "").replace(/\.$/, "");
  return DOMAIN_RE.test(d) ? d : null;
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Tracker/phishing domains → Safari Content Blocker rules (Apple's JSON
 * format for SFContentBlockerManager / a Content Blocker app extension).
 * Each rule blocks the domain and all its subdomains, http + https.
 * Invalid entries are reported in `skipped`, never silently turned into
 * over-broad rules. Safari caps a blocker list at 150,000 rules.
 */
export function generateSafariContentBlockerRules(
  domains: string[],
  opts: { action?: "block" | "block-cookies"; thirdPartyOnly?: boolean } = {},
): { rules: SafariContentBlockerRule[]; skipped: string[] } {
  const seen = new Set<string>();
  const rules: SafariContentBlockerRule[] = [];
  const skipped: string[] = [];
  for (const raw of domains) {
    const domain = normalizeDomain(raw);
    if (!domain) {
      skipped.push(raw);
      continue;
    }
    if (seen.has(domain)) continue;
    seen.add(domain);
    rules.push({
      trigger: {
        // ^https?://(any-subdomain.)?domain([/:?#]|$) — anchored so
        // "evilsbi.example.com" and "sbi.example.com.evil.com" don't match.
        "url-filter": `^https?://([^/]*\\.)?${escapeRegex(domain)}([/:?#]|$)`,
        ...(opts.thirdPartyOnly ? { "load-type": ["third-party" as const] } : {}),
      },
      action: { type: opts.action ?? "block" },
    });
  }
  return { rules, skipped };
}

export function safariContentBlockerJson(
  domains: string[],
  opts: { action?: "block" | "block-cookies"; thirdPartyOnly?: boolean } = {},
): string {
  return JSON.stringify(generateSafariContentBlockerRules(domains, opts).rules, null, 2);
}

/* ------------------------------------------------------------------ */
/* 47 — Pro license: offline Ed25519-signed keys (checkout NOT live)   */
/* ------------------------------------------------------------------ */

export const PRO_CONFIG = {
  /** Dodo Payments checkout is NOT live yet. Flip only when a real
   *  checkout + production signing key exist (docs/RELEASE_SIGNING.md). */
  checkoutLive: false as boolean,
  checkoutProvider: "Dodo Payments",
  checkoutUrl: null as string | null,
  buttonLabel: "Pro launching soon",
  priceMonthlyInr: 149,
  priceYearlyInr: 999,
  graceDays: 7,
  note: "Core safety features hamesha free rahenge. Pro sirf convenience extras ke liye hai.",
};

/**
 * Key format (paste-friendly, case-safe base32, grouped by 4):
 *   SURAKSHA-XXXX-XXXX-….<signature groups>.<checksum 8>
 * Payload segment = base32(JSON payload), signature segment =
 * base32(Ed25519 signature over "SURAKSHA.v1." + payloadSegment).
 * The trailing checksum catches copy/paste typos before crypto runs;
 * it is NOT the security check — the signature is.
 */
export type ProPlan = "pro-monthly" | "pro-yearly";

export interface LicensePayload {
  v: 1;
  plan: ProPlan;
  /** Opaque subject id (e.g. order/customer hash). Never put email/PII here:
   *  anyone holding the key can decode the payload. */
  sub: string;
  iat: number; // issued-at, epoch seconds
  exp: number; // expiry, epoch seconds
  seats: number; // devices covered (family plan = 5)
}

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text: string): Uint8Array {
  const clean = text.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    value = (value << 5) | B32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function group4(s: string): string {
  return s.match(/.{1,4}/g)?.join("-") ?? s;
}

function licenseChecksum(payloadSeg: string, sigSeg: string): string {
  return base32Encode(
    new TextEncoder().encode(checksum53(`SURAKSHA.${payloadSeg}.${sigSeg}`)),
  ).slice(0, 8);
}

export function formatLicenseKey(payload: LicensePayload, signature: Uint8Array): string {
  const payloadSeg = base32Encode(new TextEncoder().encode(JSON.stringify(payload)));
  const sigSeg = base32Encode(signature);
  return `SURAKSHA-${group4(payloadSeg)}.${group4(sigSeg)}.${licenseChecksum(payloadSeg, sigSeg)}`;
}

export type LicenseParseResult =
  | { ok: true; payload: LicensePayload; signature: Uint8Array; payloadSegment: string }
  | { ok: false; error: string };

export function parseLicenseKey(key: string): LicenseParseResult {
  const clean = key.trim().replace(/\s+/g, "");
  const m = clean.match(/^SURAKSHA-([A-Za-z2-7-]+)\.([A-Za-z2-7-]+)\.([A-Za-z2-7]{8})$/i);
  if (!m) return { ok: false, error: "Key ka format galat hai — pura SURAKSHA-… key paste karo." };
  const payloadSeg = m[1].replace(/-/g, "").toUpperCase();
  const sigSeg = m[2].replace(/-/g, "").toUpperCase();
  if (licenseChecksum(payloadSeg, sigSeg) !== m[3].toUpperCase())
    return { ok: false, error: "Key copy karte waqt kuch akshar chhoot/badla gaya (checksum fail). Dobara copy karo." };
  let payload: LicensePayload;
  try {
    payload = JSON.parse(new TextDecoder().decode(base32Decode(payloadSeg))) as LicensePayload;
  } catch {
    return { ok: false, error: "Key ke andar ka data padha nahi gaya." };
  }
  if (
    payload.v !== 1 ||
    (payload.plan !== "pro-monthly" && payload.plan !== "pro-yearly") ||
    typeof payload.sub !== "string" ||
    typeof payload.iat !== "number" ||
    typeof payload.exp !== "number" ||
    typeof payload.seats !== "number"
  )
    return { ok: false, error: "Key ka payload sahi nahi hai." };
  const signature = base32Decode(sigSeg);
  if (signature.length !== 64)
    return { ok: false, error: "Key ki signature adhoori hai." };
  return { ok: true, payload, signature, payloadSegment: payloadSeg };
}

/**
 * ⚠️ TEST ONLY keypair — generated for unit tests/dev. The private key is
 * public knowledge (it is in this open-source repo), so keys signed with
 * it prove NOTHING. Production verification must use a production public
 * key whose private half never leaves the checkout server, and must keep
 * allowTestKeys=false (the default).
 */
export const TEST_ONLY_LICENSE_KEYPAIR = {
  warning: "TEST ONLY — never accept in production",
  publicKeyJwk: {
    kty: "OKP",
    crv: "Ed25519",
    x: "iOXDg8E8-tWcpx4uIvPowxqT-wOtAn1_6HrJ96wnXEI",
    key_ops: ["verify"],
    ext: true,
  } as JsonWebKey,
  privateKeyJwk: {
    kty: "OKP",
    crv: "Ed25519",
    x: "iOXDg8E8-tWcpx4uIvPowxqT-wOtAn1_6HrJ96wnXEI",
    d: "2Bgdgew1Yhn-FPIkt3EdbplXi1tWVa19n_Y3nAgJ52E",
    key_ops: ["sign"],
    ext: true,
  } as JsonWebKey,
};

/** No production key exists yet (checkout not live). Set this to the real
 *  Ed25519 public JWK when Dodo checkout launches; until then real
 *  activation honestly reports "not-configured" instead of faking success. */
export const PRODUCTION_LICENSE_PUBLIC_KEY_JWK: JsonWebKey | null = null;

async function importEd25519(jwk: JsonWebKey, usage: KeyUsage): Promise<CryptoKey> {
  return crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, [usage]);
}

/** Issue a key. SERVER-SIDE ONLY in production (needs the private key);
 *  in this repo it exists for tests with the TEST ONLY keypair. */
export async function issueLicenseKey(
  payload: LicensePayload,
  privateKeyJwk: JsonWebKey,
): Promise<string> {
  const payloadSeg = base32Encode(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await importEd25519(privateKeyJwk, "sign");
  const sig = await crypto.subtle.sign(
    { name: "Ed25519" },
    key,
    new TextEncoder().encode(`SURAKSHA.v1.${payloadSeg}`),
  );
  return formatLicenseKey(payload, new Uint8Array(sig));
}

export type LicenseVerifyResult =
  | { status: "valid"; payload: LicensePayload }
  | { status: "expired"; payload: LicensePayload }
  | { status: "invalid"; error: string }
  | { status: "unsupported"; error: string }
  | { status: "not-configured"; error: string };

/**
 * Offline verification via WebCrypto Ed25519. Support varies (Chrome/Edge
 * 137+, Safari 17+, Firefox 129+ support Ed25519 in WebCrypto; older
 * engines throw) — that case returns "unsupported", never a fake pass.
 * A native (Tauri/Rust) verifier can implement the same interface later.
 */
export async function verifyLicenseKey(
  key: string,
  opts: {
    publicKeyJwk?: JsonWebKey | null;
    allowTestKeys?: boolean;
    now?: Date;
  } = {},
): Promise<LicenseVerifyResult> {
  const parsed = parseLicenseKey(key);
  if (!parsed.ok) return { status: "invalid", error: parsed.error };

  const publicKeyJwk =
    opts.publicKeyJwk !== undefined
      ? opts.publicKeyJwk
      : opts.allowTestKeys
        ? TEST_ONLY_LICENSE_KEYPAIR.publicKeyJwk
        : PRODUCTION_LICENSE_PUBLIC_KEY_JWK;
  if (!publicKeyJwk)
    return {
      status: "not-configured",
      error: "Pro abhi launch nahi hua hai — koi asli key abhi kaam nahi karegi. Core safety free hai.",
    };
  if (!globalThis.crypto?.subtle)
    return { status: "unsupported", error: "Is browser/engine me offline key check support nahi hai." };

  let valid: boolean;
  try {
    const pub = await importEd25519(publicKeyJwk, "verify");
    valid = await crypto.subtle.verify(
      { name: "Ed25519" },
      pub,
      parsed.signature as BufferSource,
      new TextEncoder().encode(`SURAKSHA.v1.${parsed.payloadSegment}`),
    );
  } catch {
    return {
      status: "unsupported",
      error: "Is browser/engine me Ed25519 verification support nahi hai — app update karo ya desktop app use karo.",
    };
  }
  if (!valid) return { status: "invalid", error: "Key ki signature match nahi hui — ye asli SurakshaAI Pro key nahi hai." };

  const nowSec = Math.floor((opts.now ?? new Date()).getTime() / 1000);
  if (parsed.payload.iat > nowSec + 86_400)
    return { status: "invalid", error: "Key ki issue date aage ki hai — device ki date check karo." };
  if (nowSec > parsed.payload.exp) return { status: "expired", payload: parsed.payload };
  return { status: "valid", payload: parsed.payload };
}

export interface ProActivationState {
  status: "free" | "active" | "grace" | "expired" | "invalid" | "unsupported" | "not-configured";
  plan?: ProPlan;
  expiresAt?: string;
  daysLeft?: number;
  seats?: number;
  checkoutLive: boolean;
  buttonLabel: string;
  message: string;
}

/** Pure activation-state logic from a verification result (+ grace window). */
export function proActivationState(
  result: LicenseVerifyResult | null,
  now: Date = new Date(),
): ProActivationState {
  const base = { checkoutLive: PRO_CONFIG.checkoutLive, buttonLabel: PRO_CONFIG.buttonLabel };
  if (!result)
    return { ...base, status: "free", message: "Free plan — saari core safety features chalu hain." };
  if (result.status === "valid" || result.status === "expired") {
    const expMs = result.payload.exp * 1000;
    const daysLeft = Math.ceil((expMs - now.getTime()) / 86_400_000);
    const common = {
      ...base,
      plan: result.payload.plan,
      expiresAt: new Date(expMs).toISOString(),
      daysLeft,
      seats: result.payload.seats,
    };
    if (result.status === "valid")
      return { ...common, status: "active", message: `Pro active hai — ${daysLeft} din bache hain.` };
    if (now.getTime() <= expMs + PRO_CONFIG.graceDays * 86_400_000)
      return {
        ...common,
        status: "grace",
        message: `Pro khatam ho gaya hai, ${PRO_CONFIG.graceDays} din ki grace chal rahi hai. Core safety hamesha free rahegi.`,
      };
    return { ...common, status: "expired", message: "Pro khatam ho gaya hai. Core safety features free me chalte rahenge." };
  }
  return { ...base, status: result.status, message: result.error };
}

export async function activatePro(
  key: string,
  opts: { publicKeyJwk?: JsonWebKey | null; allowTestKeys?: boolean; now?: Date } = {},
): Promise<ProActivationState> {
  return proActivationState(await verifyLicenseKey(key, opts), opts.now);
}

/* ------------------------------------------------------------------ */
/* 48 — Dukaan mode: fake-payment log for shopkeepers                  */
/* ------------------------------------------------------------------ */

/**
 * A shopkeeper's local log of claimed payments. It records what was
 * observed (screenshot shown, sound-box silent, bank app checked) — it
 * cannot verify money with any bank. "verified-in-bank" means the
 * shopkeeper personally saw the credit in their own bank/UPI app.
 */
export type DukaanClaimStatus =
  | "claimed-paid" // customer says paid / showed screenshot, not yet checked
  | "pending-verify" // checking in bank app
  | "verified-in-bank" // shopkeeper saw the credit themselves
  | "fake-confirmed"; // no credit arrived — fake screenshot / fake sound-box trick

export type DukaanMethod = "upi" | "cash" | "card" | "other";

export interface DukaanEntry {
  id: string;
  at: string; // ISO timestamp
  amountInr: number;
  method: DukaanMethod;
  status: DukaanClaimStatus;
  customerLabel?: string; // shopkeeper's own note, e.g. "neeli shirt wala"
  screenshotFlagged?: boolean; // screenshot detector raised flags
  note?: string;
}

export const DUKAAN_STATUS_LABEL: Record<DukaanClaimStatus, string> = {
  "claimed-paid": "Customer bola paid (check baki)",
  "pending-verify": "Bank app me check ho raha hai",
  "verified-in-bank": "Bank me paisa dikha ✓",
  "fake-confirmed": "Fake nikla — paisa aaya hi nahi",
};

export function addDukaanEntry(
  entries: DukaanEntry[],
  input: Omit<DukaanEntry, "id" | "at"> & { at?: string },
  now: Date = new Date(),
): { entries: DukaanEntry[]; entry?: DukaanEntry; error?: string } {
  if (!Number.isFinite(input.amountInr) || input.amountInr <= 0)
    return { entries, error: "Amount sahi likho (₹0 se zyada)." };
  if (input.amountInr > 1_000_000)
    return { entries, error: "Amount bahut bada lag raha hai — ek zero extra to nahi? ₹10,00,000 se zyada entry nahi hoti." };
  const entry: DukaanEntry = {
    id: `duk-${now.getTime()}-${Math.random().toString(36).slice(2, 8)}`,
    at: input.at ?? now.toISOString(),
    amountInr: Math.round(input.amountInr * 100) / 100,
    method: input.method,
    status: input.status,
    customerLabel: input.customerLabel?.trim() || undefined,
    screenshotFlagged: input.screenshotFlagged || undefined,
    note: input.note?.trim() || undefined,
  };
  return { entries: [entry, ...entries], entry };
}

export function updateDukaanStatus(
  entries: DukaanEntry[],
  id: string,
  status: DukaanClaimStatus,
): DukaanEntry[] {
  return entries.map((e) => (e.id === id ? { ...e, status } : e));
}

export interface DukaanDailySummary {
  date: string; // YYYY-MM-DD (local date of the entries, as given)
  totalEntries: number;
  claimedTotalInr: number; // claimed-paid + pending-verify (not yet trusted)
  verifiedTotalInr: number; // verified-in-bank — the only trusted total
  fakeTotalInr: number; // fake-confirmed — money that never arrived
  fakeCount: number;
  pendingCount: number;
  byMethod: Record<DukaanMethod, { count: number; verifiedInr: number }>;
  headline: string;
}

/** Summary for one calendar day. `date` is YYYY-MM-DD matched against the
 *  entry timestamp's date part in the entry's own offset as stored (ISO). */
export function dukaanDailySummary(entries: DukaanEntry[], date: string): DukaanDailySummary {
  const day = entries.filter((e) => e.at.slice(0, 10) === date);
  const sum = (list: DukaanEntry[]) =>
    Math.round(list.reduce((s, e) => s + e.amountInr, 0) * 100) / 100;
  const verified = day.filter((e) => e.status === "verified-in-bank");
  const fake = day.filter((e) => e.status === "fake-confirmed");
  const pending = day.filter(
    (e) => e.status === "claimed-paid" || e.status === "pending-verify",
  );
  const byMethod = {} as DukaanDailySummary["byMethod"];
  for (const method of ["upi", "cash", "card", "other"] as DukaanMethod[]) {
    const list = day.filter((e) => e.method === method);
    byMethod[method] = {
      count: list.length,
      verifiedInr: sum(list.filter((e) => e.status === "verified-in-bank")),
    };
  }
  const verifiedTotalInr = sum(verified);
  const fakeTotalInr = sum(fake);
  return {
    date,
    totalEntries: day.length,
    claimedTotalInr: sum(pending),
    verifiedTotalInr,
    fakeTotalInr,
    fakeCount: fake.length,
    pendingCount: pending.length,
    byMethod,
    headline:
      day.length === 0
        ? "Aaj koi entry nahi hai."
        : `Bank me pakka aaya: ₹${verifiedTotalInr}. ` +
          (pending.length ? `${pending.length} payment check baki hai. ` : "") +
          (fake.length
            ? `⚠️ ${fake.length} fake payment pakda gaya (₹${fakeTotalInr} aaya hi nahi tha).`
            : "Koi fake payment nahi pakda gaya aaj."),
  };
}

function csvCell(value: string | number | undefined): string {
  const s = value === undefined ? "" : String(value);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** CSV export (Excel/Sheets friendly). Oldest first, like a khata register. */
export function dukaanCsv(entries: DukaanEntry[]): string {
  const header = "date_time,amount_inr,method,status,customer,screenshot_flagged,note";
  const rows = [...entries]
    .sort((a, b) => a.at.localeCompare(b.at))
    .map((e) =>
      [
        csvCell(e.at),
        csvCell(e.amountInr),
        csvCell(e.method),
        csvCell(e.status),
        csvCell(e.customerLabel),
        csvCell(e.screenshotFlagged ? "yes" : "no"),
        csvCell(e.note),
      ].join(","),
    );
  return [header, ...rows].join("\n") + "\n";
}

export const DUKAAN_GOLDEN_RULE =
  "Screenshot ya sound-box ki awaaz = payment nahi. Paisa sirf tab mana karo jab apne bank/UPI app me credit dikhe. QR scan karne se paisa jata hai, aata nahi.";

/* ------------------------------------------------------------------ */
/* 49 — School / society pack: poster + workshop + checklist           */
/* ------------------------------------------------------------------ */

export interface WorkshopSession {
  title: string;
  minutes: number;
  audience: string;
  points: string[];
}

export const WORKSHOP_OUTLINE: WorkshopSession[] = [
  {
    title: "1. Scam pehchano (OTP / KYC / bank call)",
    minutes: 15,
    audience: "Sab ke liye",
    points: [
      "Bank/RBI/police kabhi OTP, PIN, CVV nahi maangte — jo maange, woh chor hai",
      "Live demo: ek fake KYC SMS ko SurakshaAI checker me daal kar dikhao",
      "Number save karo: cyber fraud helpline 1930, complaint cybercrime.gov.in",
    ],
  },
  {
    title: "2. Digital arrest aur courier scam",
    minutes: 15,
    audience: "Buzurg + parents khaas taur par",
    points: [
      "Video call par 'police/CBI' paisa maange to 100% fake — asli police video call par arrest nahi karti",
      "Phone kaato, parivaar ko call karo, phir 1930 par report karo",
      "Ghar ka secret code-word rakho — AI voice clone se bachav",
    ],
  },
  {
    title: "3. UPI aur QR ke jhooth",
    minutes: 10,
    audience: "Dukaandaar + sab",
    points: [
      "QR scan + PIN = paisa JATA hai, refund ke liye QR kabhi scan nahi hota",
      "Fake payment screenshot aur nakli sound-box awaaz — bank app me credit dekho tabhi samaan do",
      "Dukaan mode log me har shak wala payment likho",
    ],
  },
  {
    title: "4. Job / investment / lottery lalach",
    minutes: 10,
    audience: "Students + yuva",
    points: [
      "Pehle paisa do tab job/task milega = scam",
      "Guaranteed double return, Telegram investment group = paisa gaya",
      "Link check kiye bina form me Aadhaar/PAN/bank detail mat bharo",
    ],
  },
  {
    title: "5. Apne phone ki suraksha (hands-on)",
    minutes: 15,
    audience: "Sab ke liye",
    points: [
      "Screen lock + app updates + Play Protect / App Store se hi apps",
      "Har account ka alag password, jahan ho sake 2-step verification",
      "Family Shield me ghar walo ko jodo, checker link sab ko bhejo",
    ],
  },
];

export interface GroupChecklistItem {
  id: string;
  label: string;
  detail: string;
}

export const GROUP_CHECKLIST: GroupChecklistItem[] = [
  { id: "poster", label: "Poster lagaya", detail: "Notice board / lift / dukaan par poster (neeche wala print karo)" },
  { id: "helpline", label: "1930 sab ke phone me save", detail: "Cyber fraud helpline 1930 har member ke contacts me" },
  { id: "codeword", label: "Har ghar ka code-word set", detail: "AI voice clone / fake emergency call se bachav ke liye" },
  { id: "checker", label: "Checker link group me pin", detail: "Shak wala message/link pehle check, phir action" },
  { id: "workshop", label: "Workshop ki date fix", detail: "45–60 minute, buzurgon ke liye alag samay rakho" },
  { id: "dukaan", label: "Dukaandaaron ko dukaan mode bataya", detail: "Fake screenshot log + bank app me credit dekhne ka rule" },
  { id: "report", label: "Report karna sikhaya", detail: "1930 call + cybercrime.gov.in par complaint, screenshot sambhal kar" },
  { id: "followup", label: "Ek mahine baad follow-up", detail: "Kitne scam pakde gaye, naye tarike group me share karo" },
];

/** Printable A4 poster (standalone HTML, inline CSS, no external assets).
 *  All user-supplied fields are HTML-escaped. */
export function generatePosterHtml(opts: {
  orgName?: string;
  date?: string;
  venue?: string;
  contact?: string;
} = {}): string {
  const org = escapeHtml(opts.orgName?.trim() || "Hamari Society / School");
  const when =
    opts.date || opts.venue
      ? `<p class="when">${escapeHtml([opts.date, opts.venue].filter(Boolean).join(" · "))}</p>`
      : "";
  const contact = opts.contact
    ? `<p class="contact">Sampark: ${escapeHtml(opts.contact)}</p>`
    : "";
  return `<!doctype html>
<html lang="hi"><head><meta charset="utf-8">
<title>SurakshaAI — Scam se bacho poster</title>
<style>
  @page { size: A4; margin: 12mm; }
  body { font-family: system-ui, sans-serif; color: #111; margin: 0; }
  .poster { border: 4px solid #b91c1c; border-radius: 16px; padding: 28px; }
  h1 { font-size: 40px; margin: 0 0 4px; color: #b91c1c; }
  h2 { font-size: 22px; margin: 18px 0 8px; }
  .org { font-size: 18px; font-weight: 700; }
  .when, .contact { font-size: 16px; }
  ul { font-size: 20px; line-height: 1.55; padding-left: 26px; }
  .helpline { background: #b91c1c; color: #fff; font-size: 30px; font-weight: 800;
    text-align: center; border-radius: 12px; padding: 14px; margin-top: 20px; }
  .foot { font-size: 14px; margin-top: 14px; text-align: center; }
  @media print { button { display: none; } }
</style></head><body>
<div class="poster">
  <p class="org">${org}</p>
  <h1>🛡️ Scam se bacho!</h1>
  ${when}
  <ul>
    <li><b>OTP / PIN / CVV kisi ko mat do</b> — bank kabhi nahi maangta.</li>
    <li><b>Video call par "police" paisa maange = 100% fake.</b> Phone kaato, ghar walo ko batao.</li>
    <li><b>QR scan karne se paisa jata hai, aata nahi.</b> Refund ke liye QR kabhi scan mat karo.</li>
    <li><b>Screenshot = payment nahi.</b> Dukaandaar bhai, bank app me paisa dikhe tabhi samaan do.</li>
    <li><b>"Pehle paisa do, phir job/investment double" = lalach wala jaal.</b></li>
    <li>Shak wala link/message pehle <b>check</b> karo, click baad me.</li>
  </ul>
  <h2>Paise chale gaye to turant:</h2>
  <div class="helpline">☎️ 1930 par call karo</div>
  <p class="foot">Complaint: cybercrime.gov.in · Free checker: itspsr.github.io/suraksha-ai<br>
  SurakshaAI — muft, open-source, phone par hi chalta hai. Koi jaankari bahar nahi jati.</p>
  ${contact}
</div>
<button onclick="window.print()">Print karo</button>
</body></html>`;
}

/* ------------------------------------------------------------------ */
/* 50 — i18n: hi/en full, bn/ta/te/mr key strings + English fallback   */
/* ------------------------------------------------------------------ */

export type LangCode = "en" | "hi" | "bn" | "ta" | "te" | "mr";

export const SUPPORTED_LANGUAGES: Array<{
  code: LangCode;
  nativeName: string;
  englishName: string;
  coverage: "full" | "key-strings";
}> = [
  { code: "hi", nativeName: "हिन्दी", englishName: "Hindi", coverage: "full" },
  { code: "en", nativeName: "English", englishName: "English", coverage: "full" },
  { code: "bn", nativeName: "বাংলা", englishName: "Bengali", coverage: "key-strings" },
  { code: "ta", nativeName: "தமிழ்", englishName: "Tamil", coverage: "key-strings" },
  { code: "te", nativeName: "తెలుగు", englishName: "Telugu", coverage: "key-strings" },
  { code: "mr", nativeName: "मराठी", englishName: "Marathi", coverage: "key-strings" },
];

// I18N_DICT_START — JSON-compatible; website/i18n.js is generated from this.
export const I18N_STRINGS: Record<LangCode, Record<string, string>> = {
  "en": {
    "appName": "SurakshaAI",
    "tagline": "Free scam checker — runs on your phone, nothing is sent anywhere",
    "checkerTitle": "Check a suspicious link or message",
    "checkerSubtitle": "Paste it here first. Click later.",
    "urlLabel": "Suspicious link (URL)",
    "urlPlaceholder": "Paste the link, e.g. sbi-kyc-update.xyz",
    "checkLink": "Check link",
    "messageLabel": "Suspicious message (SMS / WhatsApp)",
    "messagePlaceholder": "Paste the full message here…",
    "checkMessage": "Check message",
    "resultSafe": "Looks safe — no scam signal found",
    "resultSuspicious": "Suspicious — be careful",
    "resultDangerous": "Dangerous — do not click or pay",
    "riskScore": "Risk score",
    "disclaimer": "This is a heuristic check, not a guarantee. When in doubt, open your bank's official app yourself.",
    "emergencyTitle": "Money already gone?",
    "call1930": "Call 1930 immediately (cyber fraud helpline)",
    "otpWarning": "Never share OTP, PIN or CVV — banks never ask.",
    "digitalArrestWarning": "Police never arrest on a video call. Hang up and tell your family.",
    "qrWarning": "Scanning a QR sends money, it never receives a refund.",
    "familyTitle": "Family Shield",
    "familySubtitle": "Keep your family's safety status in one place",
    "proTitle": "SurakshaAI Pro",
    "proLaunchingSoon": "Pro launching soon",
    "proNote": "Core safety features stay free forever.",
    "installTitle": "Install SurakshaAI",
    "privacyNote": "100% on-device. Your links and messages never leave this phone.",
    "language": "Language",
    "checkAgain": "Check another",
    "shareResult": "Share this warning",
    "helplineNote": "Complaint: cybercrime.gov.in · Helpline: 1930"
  },
  "hi": {
    "appName": "SurakshaAI — सुरक्षा AI",
    "tagline": "Muft scam checker — phone par hi chalta hai, kuch bahar nahi jata",
    "checkerTitle": "Shak wala link ya message check karo",
    "checkerSubtitle": "Pehle yahan paste karo. Click baad me.",
    "urlLabel": "Shak wala link (URL)",
    "urlPlaceholder": "Link paste karo, jaise sbi-kyc-update.xyz",
    "checkLink": "Link check karo",
    "messageLabel": "Shak wala message (SMS / WhatsApp)",
    "messagePlaceholder": "Pura message yahan paste karo…",
    "checkMessage": "Message check karo",
    "resultSafe": "Theek lag raha hai — koi scam signal nahi mila",
    "resultSuspicious": "Shak hai — sambhal kar",
    "resultDangerous": "Khatarnak hai — click ya payment bilkul mat karo",
    "riskScore": "Risk score",
    "disclaimer": "Ye ek anumaan wala check hai, guarantee nahi. Shak ho to bank ka official app khud kholo.",
    "emergencyTitle": "Paise chale gaye?",
    "call1930": "Turant 1930 par call karo (cyber fraud helpline)",
    "otpWarning": "OTP, PIN ya CVV kisi ko mat do — bank kabhi nahi maangta.",
    "digitalArrestWarning": "Police video call par arrest nahi karti. Phone kaato, ghar walo ko batao.",
    "qrWarning": "QR scan karne se paisa jata hai, refund kabhi nahi aata.",
    "familyTitle": "Family Shield",
    "familySubtitle": "Parivaar ki suraksha sthiti ek jagah",
    "proTitle": "SurakshaAI Pro",
    "proLaunchingSoon": "Pro launching soon",
    "proNote": "Core safety features hamesha muft rahenge.",
    "installTitle": "SurakshaAI install karo",
    "privacyNote": "100% phone par. Aapke link/message is phone se bahar nahi jate.",
    "language": "Bhasha",
    "checkAgain": "Ek aur check karo",
    "shareResult": "Ye chetaavni share karo",
    "helplineNote": "Complaint: cybercrime.gov.in · Helpline: 1930"
  },
  "bn": {
    "appName": "SurakshaAI",
    "tagline": "বিনামূল্যে স্ক্যাম চেকার — ফোনেই চলে, কিছুই বাইরে যায় না",
    "checkerTitle": "সন্দেহজনক লিঙ্ক বা মেসেজ যাচাই করুন",
    "checkLink": "লিঙ্ক যাচাই করুন",
    "checkMessage": "মেসেজ যাচাই করুন",
    "resultSafe": "নিরাপদ মনে হচ্ছে — কোনো স্ক্যাম সংকেত পাওয়া যায়নি",
    "resultSuspicious": "সন্দেহজনক — সাবধান থাকুন",
    "resultDangerous": "বিপজ্জনক — ক্লিক বা পেমেন্ট করবেন না",
    "emergencyTitle": "টাকা চলে গেছে?",
    "call1930": "এখনই 1930-এ কল করুন (সাইবার জালিয়াতি হেল্পলাইন)",
    "otpWarning": "OTP, PIN বা CVV কাউকে দেবেন না — ব্যাংক কখনো চায় না।",
    "qrWarning": "QR স্ক্যান করলে টাকা যায়, রিফান্ড আসে না।",
    "proLaunchingSoon": "Pro শীঘ্রই আসছে",
    "language": "ভাষা"
  },
  "ta": {
    "appName": "SurakshaAI",
    "tagline": "இலவச மோசடி சோதனை — உங்கள் போனிலேயே இயங்கும், எதுவும் வெளியே செல்லாது",
    "checkerTitle": "சந்தேகமான இணைப்பு அல்லது செய்தியைச் சோதிக்கவும்",
    "checkLink": "இணைப்பைச் சோதி",
    "checkMessage": "செய்தியைச் சோதி",
    "resultSafe": "பாதுகாப்பாகத் தெரிகிறது — மோசடி அறிகுறி இல்லை",
    "resultSuspicious": "சந்தேகம் — கவனமாக இருங்கள்",
    "resultDangerous": "ஆபத்து — கிளிக் செய்யவோ பணம் செலுத்தவோ வேண்டாம்",
    "emergencyTitle": "பணம் போய்விட்டதா?",
    "call1930": "உடனே 1930-ஐ அழைக்கவும் (சைபர் மோசடி உதவி எண்)",
    "otpWarning": "OTP, PIN, CVV யாருக்கும் கொடுக்காதீர்கள் — வங்கி கேட்காது.",
    "qrWarning": "QR ஸ்கேன் செய்தால் பணம் போகும், ரீஃபண்ட் வராது.",
    "proLaunchingSoon": "Pro விரைவில் வருகிறது",
    "language": "மொழி"
  },
  "te": {
    "appName": "SurakshaAI",
    "tagline": "ఉచిత స్కామ్ చెకర్ — మీ ఫోన్‌లోనే నడుస్తుంది, ఏదీ బయటకు వెళ్లదు",
    "checkerTitle": "అనుమానాస్పద లింక్ లేదా మెసేజ్‌ను తనిఖీ చేయండి",
    "checkLink": "లింక్ తనిఖీ చేయి",
    "checkMessage": "మెసేజ్ తనిఖీ చేయి",
    "resultSafe": "సురక్షితంగా ఉంది — స్కామ్ సంకేతం కనబడలేదు",
    "resultSuspicious": "అనుమానం — జాగ్రత్తగా ఉండండి",
    "resultDangerous": "ప్రమాదం — క్లిక్ చేయవద్దు, డబ్బు పంపవద్దు",
    "emergencyTitle": "డబ్బు పోయిందా?",
    "call1930": "వెంటనే 1930కు కాల్ చేయండి (సైబర్ మోసం హెల్ప్‌లైన్)",
    "otpWarning": "OTP, PIN, CVV ఎవరికీ ఇవ్వవద్దు — బ్యాంకు ఎప్పుడూ అడగదు.",
    "qrWarning": "QR స్కాన్ చేస్తే డబ్బు వెళ్తుంది, రీఫండ్ రాదు.",
    "proLaunchingSoon": "Pro త్వరలో వస్తోంది",
    "language": "భాష"
  },
  "mr": {
    "appName": "SurakshaAI",
    "tagline": "मोफत स्कॅम चेकर — फोनवरच चालते, काहीही बाहेर जात नाही",
    "checkerTitle": "संशयास्पद लिंक किंवा मेसेज तपासा",
    "checkLink": "लिंक तपासा",
    "checkMessage": "मेसेज तपासा",
    "resultSafe": "सुरक्षित वाटते — स्कॅमचा संकेत सापडला नाही",
    "resultSuspicious": "संशय आहे — काळजी घ्या",
    "resultDangerous": "धोकादायक — क्लिक किंवा पेमेंट करू नका",
    "emergencyTitle": "पैसे गेले का?",
    "call1930": "लगेच 1930 वर कॉल करा (सायबर फसवणूक हेल्पलाइन)",
    "otpWarning": "OTP, PIN किंवा CVV कोणालाही देऊ नका — बँक कधीही मागत नाही.",
    "qrWarning": "QR स्कॅन केल्याने पैसे जातात, रिफंड येत नाही.",
    "proLaunchingSoon": "Pro लवकरच येत आहे",
    "language": "भाषा"
  }
};
// I18N_DICT_END

export type I18nKey = keyof (typeof I18N_STRINGS)["en"];

/** Normalise "hi-IN", "bn_BD", "TA" → supported code; unknown → "en". */
export function resolveLanguage(input?: string | null): LangCode {
  if (!input) return "en";
  const code = input.trim().toLowerCase().split(/[-_]/)[0];
  return (SUPPORTED_LANGUAGES.some((l) => l.code === code) ? code : "en") as LangCode;
}

/** Translate with English fallback, then the key itself (never blank).
 *  Supports {name} placeholders via `vars`. */
export function t(
  lang: LangCode | string,
  key: string,
  vars?: Record<string, string | number>,
): string {
  const code = resolveLanguage(lang);
  let text = I18N_STRINGS[code][key] ?? I18N_STRINGS.en[key] ?? key;
  if (vars) {
    for (const [name, value] of Object.entries(vars)) {
      text = text.replaceAll(`{${name}}`, String(value));
    }
  }
  return text;
}

/** Keys missing from a language (they fall back to English at runtime). */
export function missingI18nKeys(lang: LangCode): string[] {
  return Object.keys(I18N_STRINGS.en).filter((k) => !(k in I18N_STRINGS[lang]));
}
